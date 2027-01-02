use showcase_retry_clamp::clamp_retry_delay_ms;

#[test]
fn base_smoke_keeps_in_range_delay() {
    assert_eq!(clamp_retry_delay_ms(200, 100, 300), 200);
}
