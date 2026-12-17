//! Classic preset motion from the supplied Workshop 3849944732 renderer.
//! State belongs to the surface. No global timers, allocations or device I/O.
use std::f64::consts::FRAC_PI_2;

fn step(state: &mut [f64; 16], t: f64, x: f64, y: f64, pressed: bool) {
    let [yaw, pitch, pupil, lid, threat, glitch, vx, vy, mx, my, moved, blink, next, click, previous, ready] = state;
    if *ready == 0.0 {
        *ready = 1.0;
        *pupil = 1.0;
        *blink = -1.0;
        *next = 5.5;
    }
    let dt = (t - *previous).clamp(0.001, 0.05);
    *previous = t;
    if x.is_finite() && y.is_finite() {
        *mx = x.clamp(-1.0, 1.0);
        *my = y.clamp(-1.0, 1.0);
        *moved = t;
    }
    if pressed {
        *blink = 0.0;
        *click = 1.0;
        *glitch = 0.75;
    }
    let (tx, ty) = if t - *moved > 6.0 {
        ((t*0.45).sin()*0.46 + (t*0.95).cos()*0.14, (t*0.36).cos()*0.28)
    } else { (*mx, *my) };
    if t > *next && *blink < 0.0 {
        *blink = 0.0;
        *next = t + 8.0 + ((t*1.9).sin()*0.5 + 0.5)*3.6;
    }
    let mut shut = 0.0;
    if *blink >= 0.0 {
        *blink += dt;
        let u = *blink / (0.25 / 0.55);
        if u < 0.34 { shut = (u/0.34*FRAC_PI_2).sin(); }
        else if u < 0.44 { shut = 1.0; }
        else if u < 1.0 { shut = ((1.0-(u-0.44)/0.56)*FRAC_PI_2).sin(); }
        else { *blink = -1.0; }
    }
    *click = (*click - dt*2.2).max(0.0);
    *glitch = (*glitch - dt*3.5).max(0.0);
    let a = (tx*0.56 + 0.005*(t*2.1).sin() + 0.0025*(t*4.7).cos()).clamp(-0.62,0.62);
    let b = (ty*0.44 + 0.004*(t*1.9).cos() + 0.002*(t*4.1).sin()).clamp(-0.46,0.46);
    *vx += ((a - *yaw)*72.0 - *vx*15.0)*dt;
    *vy += ((b - *pitch)*72.0 - *vy*15.0)*dt;
    *yaw += *vx*dt;
    *pitch += *vy*dt;
    let proximity = (1.0 - tx.hypot(ty)/0.85).clamp(0.0,1.0);
    *threat = (proximity*0.85 + *click*0.9).min(1.25);
    *pupil += (1.12 - 0.46*proximity - 0.25 * *click - *pupil)*(dt*10.0).min(1.0);
    *lid = ((0.72 - 0.14 * *click - 0.06*proximity)*(1.0-shut)).clamp(0.0,0.88);
}

/// # Safety
/// The JNI bridge supplies one exclusive stack array of 16 doubles.
#[no_mangle]
pub unsafe extern "C" fn crimson_step(s: *mut [f64;16], t:f64, x:f64, y:f64, down:i32) {
    step(unsafe { &mut *s }, t, x, y, down != 0)
}

#[test]
fn click_reopens_and_idle_blinks() {
    let mut s = [0.;16];
    for i in 0..=600 {
        let t = i as f64/100.;
        step(&mut s,t,if i==100 {0.8} else {f64::NAN},0.,i==100);
        assert!(s.iter().all(|v| v.is_finite()));
        if i==100 {assert!(s[5]>0.7);}
        if i==116 || i==567 {assert_eq!(s[3],0.0);}
        if i==147 {assert!(s[0]>0.4 && s[3]>0.69 && s[5]==0.0);}
    }
}
