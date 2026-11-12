use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=c/zstd_state.c");
    let include = std::env::var("DEP_ZSTD_INCLUDE").expect("zstd-sys publishes its include folder");
    let lib = PathBuf::from(include.split(';').next().unwrap_or_default());
    let mut b = cc::Build::new();
    b.file("c/zstd_state.c")
        .include(&lib)
        .include(lib.join("common"))
        .include(lib.join("legacy"))
        .define("ZSTD_LEGACY_SUPPORT", Some("1"))
        .define("ZSTD_LIB_DEPRECATED", Some("0"))
        .define("XXH_PRIVATE_API", Some(""))
        .define("ZSTDLIB_VISIBILITY", Some(""))
        .define("ZDICTLIB_VISIBILITY", Some(""))
        .define("ZSTDERRORLIB_VISIBILITY", Some(""))
        .warnings(false);
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if arch != "x86_64" || std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        b.define("ZSTD_DISABLE_ASM", Some(""));
    }
    b.compile("szip_zstd_state");
}
