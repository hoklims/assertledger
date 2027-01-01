// Local indices only. The Rust adapter sends the actual names to the core.
pub const OUTCOMES: [&str; 8] = [
    "PASS",
    "ASSERTION_FAILURE",
    "COLLECTION_FAILURE",
    "COMPILE_FAILURE",
    "PROCESS_CRASH",
    "TIMEOUT",
    "INFRA_ERROR",
    "NO_TEST_DISCOVERED",
];

pub fn check() {
    let flags = [(false, false), (false, true), (true, false), (true, true)];
    let tags = [0u8, 1, 2, 3, 4, 5, 6, 7];
    for first in tags {
        for second in tags {
            for (attr1, seen1) in flags {
                for (attr2, seen2) in flags {
                    let actual = super::credit(first, second, attr1, attr2, seen1, seen2);
                    // Exactly one pair of fully observed, attributed failures qualifies.
                    let expected = (first, second, attr1, attr2, seen1, seen2)
                        == (1, 1, true, true, true, true);
                    assert_eq!(actual, expected);
                }
            }
        }
    }
}
