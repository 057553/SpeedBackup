use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};
// Bionic time.h uses long for both time_t and tm_gmtoff. libc owns tm_zone.
#[repr(C)]
struct Tm {
    sec: i32,
    min: i32,
    hour: i32,
    day: i32,
    month: i32,
    year: i32,
    weekday: i32,
    yearday: i32,
    dst: i32,
    offset: std::ffi::c_long,
    zone: *const std::ffi::c_char,
}
pub(crate) fn since_backup(value: &str) -> Option<u64> {
    extern "C" {
        fn mktime(t: *mut Tm) -> std::ffi::c_long;
    }
    let (date, time) = value.split_once(' ')?;
    let parse = |s: &str| s.parse::<i32>().ok();
    let [y, m, d]: [i32; 3] = date
        .split(['.', '-'])
        .map(parse)
        .collect::<Option<Vec<_>>>()?
        .try_into()
        .ok()?;
    let [h, min, sec]: [i32; 3] = time
        .split(':')
        .map(parse)
        .collect::<Option<Vec<_>>>()?
        .try_into()
        .ok()?;
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let mut tm = Tm {
        sec,
        min,
        hour: h,
        day: d,
        month: m - 1,
        year: y - 1900,
        weekday: 0,
        yearday: 0,
        dst: -1,
        offset: 0,
        zone: std::ptr::null(),
    };
    // SAFETY: Bionic mktime receives a fully initialized, writable struct tm.
    let past = u64::try_from(unsafe { mktime(&mut tm) }).ok()?;
    if [tm.year, tm.month, tm.day, tm.hour, tm.min, tm.sec] != [y - 1900, m - 1, d, h, min, sec] {
        return None;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs()
        .checked_sub(past)
}
pub(crate) fn now() -> io::Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs()
        .try_into()
        .map_err(io::Error::other)
}
fn local(seconds: i64) -> io::Result<Tm> {
    unsafe extern "C" {
        fn localtime_r(time: *const std::ffi::c_long, out: *mut Tm) -> *mut Tm;
    }
    let seconds = std::ffi::c_long::try_from(seconds).map_err(io::Error::other)?;
    let mut tm = std::mem::MaybeUninit::<Tm>::uninit();
    // Bionic initializes the entire struct on success. Never dereference tm_zone.
    unsafe {
        if localtime_r(&seconds, tm.as_mut_ptr()).is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(tm.assume_init())
    }
}
pub(crate) fn stamp() -> io::Result<String> {
    let t = local(now()?)?;
    Ok(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        1900 + t.year,
        1 + t.month,
        t.day,
        t.hour,
        t.min,
        t.sec
    ))
}
pub(crate) fn hm() -> io::Result<String> {
    let t = local(now()?)?;
    Ok(format!("{:02}:{:02}", t.hour, t.min))
}
pub(crate) fn day_and_alarm(seconds: i64, time: &str) -> io::Result<(String, i64, i64)> {
    unsafe extern "C" {
        fn mktime(t: *mut Tm) -> std::ffi::c_long;
    }
    let (h, m) = time.split_once(':').ok_or(io::ErrorKind::InvalidInput)?;
    let hour = h.parse::<i32>().map_err(io::Error::other)?;
    let minute = m.parse::<i32>().map_err(io::Error::other)?;
    if !(0..24).contains(&hour) || !(0..60).contains(&minute) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let current = local(seconds)?;
    let today = format!(
        "{:04}-{:02}-{:02}",
        current.year + 1900,
        current.month + 1,
        current.day
    );
    // Advance the civil date, not 86400 seconds. mktime normalizes month
    // boundaries and chooses the DST offset independently for each target.
    let at = |day, hour, min| -> io::Result<i64> {
        let mut tm = Tm {
            day,
            hour,
            min,
            sec: 0,
            dst: -1,
            year: current.year,
            month: current.month,
            weekday: 0,
            yearday: 0,
            offset: 0,
            zone: std::ptr::null(),
        };
        let value = unsafe { mktime(&mut tm) };
        if value < 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(value as i64)
    };
    Ok((
        today,
        at(current.day, hour, minute)?,
        at(current.day + 1, 0, 0)?,
    ))
}
#[test]
fn local_alarm_and_calendar_rollover() -> io::Result<()> {
    let (_, at, next) = day_and_alarm(1709208000, "11:37")?;
    let t = local(at)?;
    assert_eq!((t.hour, t.min, t.sec), (11, 37, 0));
    let midnight = local(next)?;
    assert_eq!((midnight.hour, midnight.min, midnight.sec), (0, 0, 0));
    assert!(next > at);
    assert!(day_and_alarm(at, "24:00").is_err());
    assert!(day_and_alarm(at, "07:60").is_err());
    Ok(())
}
