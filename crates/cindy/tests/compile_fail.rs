//! The macros' refusals, pinned to the message the user sees. Refresh
//! the snapshots after an intended change with `TRYBUILD=overwrite`.

#[test]
fn macros_refuse_misuse_with_a_clear_message() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/fail/*.rs");
    t.pass("tests/ui/pass/*.rs");
}
