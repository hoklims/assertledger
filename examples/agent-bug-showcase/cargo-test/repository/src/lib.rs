/// Clamps a retry delay (in milliseconds) to `[min_ms, max_ms]`.
pub fn clamp_retry_delay_ms(delay_ms: u64, min_ms: u64, max_ms: u64) -> u64 {
    if delay_ms < min_ms {
        min_ms
    } else if delay_ms > max_ms {
        max_ms
    } else {
        delay_ms
    }
}
