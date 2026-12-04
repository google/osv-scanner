// Just something to make sure the cfg-if crate is used by the binary
cfg_if::cfg_if! {
    if #[cfg(unix)] {
        const OS: &str = "unix";
    } else {
        const OS: &str = "other";
    }
}

fn main() {
    println!("Hello, {OS} world!");
}
