//! Expands a compressed symbol file (`name.pd_`, a Microsoft cabinet holding one file) with the sibling `cabkit`
//! reader, under hard caps on the compressed size, the expanded size and the number of files in the cabinet
//! (`docs/architecture.md` section 2; `docs/protocol.md` rows 11 to 13). The member's name is never used.
//!
//! The file is decoded one `CFDATA` block at a time as it is read, so an expansion costs the memory of the cabinet, one
//! block and the decoder's window, whatever it expands to.

use std::io::{self, Read};

use cabkit::cab::{Blocks, Cabinet, Compression};
use cabkit::lzx::LzxDecoder;
use cabkit::mszip::MszipDecoder;
use cabkit::{Error, Limits};

use crate::resolver::FetchError;

/// The largest window of cabinet LZX, 2^21 bytes. The window is the decoder's memory and not output, so it is not held
/// to [`CompressedLimits::max_expanded`], which a lookup lowers to what is left of its byte budget.
const MAX_LZX_WINDOW: usize = 1 << 21;

/// The caps on one compressed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressedLimits {
    /// The most bytes of cabinet read from an upstream.
    pub max_compressed: u64,
    /// The most bytes a cabinet may expand to, checked before and while it is expanded.
    pub max_expanded: u64,
}

impl Default for CompressedLimits {
    /// 256 MiB of cabinet and 1 GiB expanded.
    fn default() -> Self {
        Self {
            max_compressed: 256 << 20,
            max_expanded: 1 << 30,
        }
    }
}

/// Reads at most `limits.max_compressed` bytes of cabinet from `body`.
///
/// # Errors
///
/// [`FetchError::TooLarge`] when the body is longer; [`FetchError::Failed`] when it cannot be read to its end.
pub fn read_cabinet(body: &mut dyn Read, limits: &CompressedLimits) -> Result<Vec<u8>, FetchError> {
    let mut bytes = Vec::new();
    let mut capped = body.take(limits.max_compressed.saturating_add(1));
    match capped.read_to_end(&mut bytes) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::FileTooLarge => return Err(FetchError::TooLarge),
        Err(_) => return Err(FetchError::Failed),
    }
    if bytes.len() as u64 > limits.max_compressed {
        return Err(FetchError::TooLarge);
    }
    Ok(bytes)
}

enum Decoder {
    Stored,
    Mszip(MszipDecoder),
    Lzx(Box<LzxDecoder>),
}

/// The one file of a cabinet, decoded as it is read.
///
/// A read that fails leaves the reason in [`Expanded::failure`].
pub struct Expanded<'a> {
    blocks: Blocks<'a>,
    decoder: Decoder,
    /// The output of the last block decoded, handed out from `at`.
    block: Vec<u8>,
    at: usize,
    /// Folder bytes before the file that are still to be passed over.
    skip: usize,
    /// Bytes of the file still to be handed out.
    left: usize,
    consumed: usize,
    produced: usize,
    max_output: usize,
    max_ratio: usize,
    failure: Option<FetchError>,
}

impl Expanded<'_> {
    /// Why a read failed: the cabinet was [`FetchError::Rejected`], or [`FetchError::TooLarge`].
    #[must_use]
    pub fn failure(&self) -> Option<FetchError> {
        self.failure
    }

    /// Decodes the next block, within the limits `cabkit` applies to a folder it decodes whole.
    fn decode(&mut self) -> Result<(), FetchError> {
        let rejected = FetchError::Rejected;
        let block = self
            .blocks
            .next()
            .ok_or(rejected)?
            .map_err(|e| refuse(&e))?;
        let size = usize::from(block.cb_uncomp);
        self.consumed = self.consumed.saturating_add(block.payload.len().max(1));
        self.block.clear();
        match &mut self.decoder {
            Decoder::Stored => self.block.extend_from_slice(block.payload),
            Decoder::Mszip(mszip) => mszip
                .decode_block(block.payload, size, &mut self.block)
                .map_err(|e| refuse(&e))?,
            Decoder::Lzx(lzx) => lzx
                .decode_block(block.payload, size, &mut self.block)
                .map_err(|e| refuse(&e))?,
        }
        if self.block.len() != size {
            return Err(rejected);
        }
        self.produced = self.produced.saturating_add(size);
        if self.produced > self.max_output {
            return Err(FetchError::TooLarge);
        }
        if !matches!(self.decoder, Decoder::Stored)
            && self.produced / self.consumed > self.max_ratio
        {
            return Err(rejected);
        }
        self.at = self.skip.min(size);
        self.skip -= self.at;
        Ok(())
    }
}

impl Read for Expanded<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        while self.left > 0 {
            let ready = self.block.get(self.at..).unwrap_or_default();
            let n = ready.len().min(buffer.len()).min(self.left);
            if let (Some(to), Some(from), true) = (buffer.get_mut(..n), ready.get(..n), n > 0) {
                to.copy_from_slice(from);
                self.at += n;
                self.left -= n;
                return Ok(n);
            }
            if let Err(why) = self.decode() {
                self.failure = Some(why);
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(0)
    }
}

fn refuse(error: &Error) -> FetchError {
    match error {
        Error::LimitExceeded("member size" | "folder output") => FetchError::TooLarge,
        _ => FetchError::Rejected,
    }
}

/// The one file of the cabinet `bytes`, to be read.
///
/// # Errors
///
/// [`FetchError::TooLarge`] when the file would be larger than the cap, [`FetchError::Rejected`] when `bytes` is not
/// a cabinet holding exactly one file. What only shows while decoding fails the read instead.
pub fn expand<'a>(bytes: &'a [u8], limits: &CompressedLimits) -> Result<Expanded<'a>, FetchError> {
    let cap = usize::try_from(limits.max_expanded).unwrap_or(usize::MAX);
    let cab_limits = Limits {
        max_input: bytes.len(),
        max_folders: 1,
        max_files: 1,
        max_member: cap,
        max_output: cap,
        ..Limits::default()
    };
    let cabinet = Cabinet::parse(bytes, &cab_limits).map_err(|e| refuse(&e))?;
    let [file] = cabinet.files() else {
        return Err(FetchError::Rejected);
    };
    let index = usize::from(file.folder);
    let folder = cabinet.folders().get(index).ok_or(FetchError::Rejected)?;
    let size = usize::try_from(file.size).map_err(|_| FetchError::TooLarge)?;
    let skip = usize::try_from(file.offset).map_err(|_| FetchError::Rejected)?;
    let end = skip.checked_add(size).ok_or(FetchError::Rejected)?;
    if size > cap || end > cap || end > folder.uncompressed_size {
        return Err(FetchError::TooLarge);
    }
    let decoder = match folder.compression {
        Compression::Stored => Decoder::Stored,
        Compression::Mszip => Decoder::Mszip(MszipDecoder::new()),
        Compression::Lzx { window } => Decoder::Lzx(Box::new(
            LzxDecoder::new(window, MAX_LZX_WINDOW).map_err(|e| refuse(&e))?,
        )),
        Compression::Quantum => return Err(FetchError::Rejected),
    };
    Ok(Expanded {
        blocks: cabinet.blocks(index).map_err(|e| refuse(&e))?,
        decoder,
        block: Vec::new(),
        at: 0,
        skip,
        left: size,
        consumed: 0,
        produced: 0,
        max_output: cap,
        max_ratio: cab_limits.max_ratio,
        failure: None,
    })
}
