//! The intruder's `file:` payload reader. Payload sets, processing rules and attack types are
//! `kage_intruder::payloads` and `kage_intruder::classic`.

use kage_script::CallError;

/// Largest `file:` payload list.
const MAX_PAYLOAD_FILE: u64 = 64 << 20;

/// The last `file:` read error, with its code.
pub(super) type ReadFailure = std::rc::Rc<std::cell::Cell<Option<CallError>>>;

/// The `file:` reader of `d` for `kage_intruder::payloads::set_of`: a regular project file
/// (DR-3) of at most 64 MiB. The lib sees only the message; the cell keeps the last read
/// error with its code (`not_found`, …) for the caller to return.
pub(super) fn file_reader(
    d: &crate::daemon::Daemon,
) -> (impl Fn(&str) -> Result<Vec<u8>, String> + '_, ReadFailure) {
    let failed = ReadFailure::default();
    let slot = failed.clone();
    let read = move |p: &str| {
        crate::confine::read_confined(d, p, MAX_PAYLOAD_FILE, "payload file")
            .map(|(_, b)| b)
            .map_err(|e| {
                let message = e.message.clone();
                slot.set(Some(e));
                message
            })
    };
    (read, failed)
}
