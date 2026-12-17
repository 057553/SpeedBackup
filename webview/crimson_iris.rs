//! Rebuild from the project root with rustc webview/crimson_iris.rs -O,
//! then run the executable. The APK needs only the 129 × 129 ASCII texture.
use std::f64::consts::TAU;
use std::fmt::Write;

fn main() -> std::io::Result<()> {
    let mut texture = String::new();
    for y in -64..=64 {
        for x in -64..=64 {
            let (u, v) = (x as f64 / 64., y as f64 / 64.);
            let r = u.hypot(v);
            let a = v.atan2(u);
            let bend = a + 0.024 * (17. * a + r * 8.).sin() + 0.01 * (31. * a - r * 5.).cos();
            let fibers = (43. * bend).sin() * 0.20 + (73. * bend + 4. * r).cos() * 0.16
                + (119. * bend - 2. * r).sin() * 0.14 + (11. * a).cos() * 0.09;
            let ring = |center: f64, width: f64| (-((r - center) / width).powi(2)).exp();
            let grooves = (r * 10. * TAU + 2. * (9. * a).sin()).cos() * 0.055;
            let light = (0.49 + fibers + grooves) * (1. - 0.33 * v)
                + 0.26 * ring(0.49 + 0.04 * (13. * a).sin(), 0.049)
                - 0.35 * ring(0.91, 0.07) + 0.39 * ring(0.98, 0.018);
            let level = if r > 1. { 0 } else { (light * 15.).round().clamp(1., 15.) as u8 };
            write!(texture, "{level:x}").unwrap();
        }
        texture.push('\n');
    }
    std::fs::write("webview/res/raw/crimson_iris.txt", texture)
}
