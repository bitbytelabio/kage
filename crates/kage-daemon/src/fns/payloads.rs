//! The intruder's `file:` payload reader. Payload sets, processing rules and attack types are
//! `kage_intruder::payloads` and `kage_intruder::classic`.

/// Largest `file:` payload list.
const MAX_PAYLOAD_FILE: u64 = 64 << 20;

/// The `file:` reader of `d` for `kage_intruder::payloads::set_of`: a regular project file
/// (DR-3) of at most 64 MiB.
pub(super) fn file_reader(
    d: &crate::daemon::Daemon,
) -> impl Fn(&str) -> Result<Vec<u8>, String> + '_ {
    move |p| {
        crate::confine::read_confined(d, p, MAX_PAYLOAD_FILE, "payload file")
            .map(|(_, b)| b)
            .map_err(|e| e.message)
    }
}
