#![cfg_attr(windows, windows_subsystem = "windows")]
#[cfg(windows)]
mod gui;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
fn main() -> eframe::Result<()> {
    gui::run()
}
#[cfg(not(windows))]
fn main() {
    eprintln!("Quem Tá na Porta? é um aplicativo para Windows.");
}
