const MODE: cindy::builtin::path::Mode = cindy::mode!(0o644);

fn main() {
    assert_eq!(MODE.to_string(), "0o644");
    assert_eq!(cindy::mode!(0o4_755).to_string(), "0o4755");
}
