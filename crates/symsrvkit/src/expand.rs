//! Expands a compressed symbol file (`name.pd_`, a Microsoft cabinet holding one file) with the sibling `cabkit`
//! reader, under hard caps on the compressed size, the expanded size and the number of files in the cabinet
//! (`docs/architecture.md` section 2; `docs/protocol.md` rows 11 to 13). The member's name is never used.
//!
//! The file is read through `cabkit`'s member reader, which decodes one `CFDATA` block at a time, so an expansion costs
//! the memory of the cabinet, one block and the decoder's window, whatever it expands to. A damaged block is found only
//! when the reading reaches it: the file is whole only once a read has returned 0.

use std::io::{self, Read};

use cabkit::cab::{Cabinet, MemberReader};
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

/// The one file of a cabinet, decoded as it is read.
///
/// A read that fails leaves the reason in [`Expanded::failure`].
pub struct Expanded<'a> {
    member: MemberReader<'a, 'a>,
    failure: Option<FetchError>,
}

impl Expanded<'_> {
    /// Why a read failed: the cabinet was [`FetchError::Rejected`], or [`FetchError::TooLarge`].
    #[must_use]
    pub fn failure(&self) -> Option<FetchError> {
        self.failure
    }
}

impl Read for Expanded<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.member.read(buffer).inspect_err(|e| {
            let why = e.get_ref().and_then(|inner| inner.downcast_ref::<Error>());
            self.failure = Some(why.map_or(FetchError::Rejected, refuse));
        })
    }
}

/// A refusal for size is never a verdict on the cabinet: it must not be quarantined.
fn refuse(error: &Error) -> FetchError {
    match error {
        Error::LimitExceeded("member size" | "folder output" | "total output") => {
            FetchError::TooLarge
        }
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
    // Field by field: `cabkit::Limits` is `#[non_exhaustive]`, so it cannot be written as a literal here.
    let mut cab_limits = Limits::default();
    cab_limits.max_input = bytes.len();
    cab_limits.max_folders = 1;
    cab_limits.max_files = 1;
    cab_limits.max_member = cap;
    cab_limits.max_output = cap;
    // One member of one folder, and `max_output` already holds the whole folder to the cap.
    cab_limits.max_total = cap;
    cab_limits.max_window = MAX_LZX_WINDOW;
    let cabinet = Cabinet::parse(bytes, &cab_limits).map_err(|e| refuse(&e))?;
    let [file] = cabinet.files() else {
        return Err(FetchError::Rejected);
    };
    let member = cabinet
        .member_reader(file.name, &cab_limits)
        .map_err(|e| refuse(&e))?;
    Ok(Expanded {
        member,
        failure: None,
    })
}
