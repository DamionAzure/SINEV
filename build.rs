fn main() {
    println!("cargo:rerun-if-env-changed=ADS_LIB_DIR");
    let dir = std::env::var("ADS_LIB_DIR").expect("set ADS_LIB_DIR to the folder holding libads.so");
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-lib=dylib=ads");
    if std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("unix") {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
    }
}
