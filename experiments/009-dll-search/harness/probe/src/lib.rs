//! A stand-in for `wireguard.dll`. Built twice: PROBE_ID=1 is the genuine
//! copy, PROBE_ID=2 is the planted one.

#[no_mangle]
pub extern "C" fn smuga_probe_id() -> u32 {
    match option_env!("PROBE_ID") {
        Some("1") => 1,
        Some("2") => 2,
        _ => 0,
    }
}
