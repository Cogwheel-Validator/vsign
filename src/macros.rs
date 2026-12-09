//! Error and terminal status macros

/// Create an error of the given kind with a formatted message
macro_rules! format_err {
    ($kind:expr, $msg:expr) => {
        $kind.context($crate::error::Message::new($msg))
    };
    ($kind:expr, $fmt:expr, $($arg:tt)+) => {
        format_err!($kind, &format!($fmt, $($arg)+))
    };
}

/// Return an error of the given kind with a formatted message
macro_rules! fail {
    ($kind:expr, $msg:expr) => {
        return Err(format_err!($kind, $msg).into())
    };
    ($kind:expr, $fmt:expr, $($arg:tt)+) => {
        fail!($kind, &format!($fmt, $($arg)+))
    };
}

/// Return an error of the given kind with a formatted message unless `cond` holds
macro_rules! ensure {
    ($cond:expr, $kind:expr, $msg:expr) => {
        if !($cond) {
            return Err(format_err!($kind, $msg).into());
        }
    };
    ($cond:expr, $kind:expr, $fmt:expr, $($arg:tt)+) => {
        ensure!($cond, $kind, format!($fmt, $($arg)+))
    };
}

/// Print a green, right-aligned status line to stderr, e.g. `   Generated config`
macro_rules! status_ok {
    ($status:expr, $msg:expr) => {
        $crate::terminal::status($crate::terminal::Style::Ok, $status, &$msg)
    };
    ($status:expr, $fmt:expr, $($arg:tt)+) => {
        status_ok!($status, format!($fmt, $($arg)+))
    };
}

/// Print a yellow `warning:` line to stderr
#[allow(unused_macros)]
macro_rules! status_warn {
    ($msg:expr) => {
        $crate::terminal::status($crate::terminal::Style::Warn, "warning:", &$msg)
    };
    ($fmt:expr, $($arg:tt)+) => {
        status_warn!(format!($fmt, $($arg)+))
    };
}

/// Print a red `error:` line to stderr
macro_rules! status_err {
    ($msg:expr) => {
        $crate::terminal::status($crate::terminal::Style::Err, "error:", &$msg)
    };
    ($fmt:expr, $($arg:tt)+) => {
        status_err!(format!($fmt, $($arg)+))
    };
}

/// Print an attribute and its value, e.g. `public key: ...`, in green
#[allow(unused_macros)]
macro_rules! status_attr_ok {
    ($attr:expr, $msg:expr) => {
        $crate::terminal::attr($crate::terminal::Style::Ok, $attr, &$msg)
    };
    ($attr:expr, $fmt:expr, $($arg:tt)+) => {
        status_attr_ok!($attr, format!($fmt, $($arg)+))
    };
}

/// Print an attribute and its value in red
#[allow(unused_macros)]
macro_rules! status_attr_err {
    ($attr:expr, $msg:expr) => {
        $crate::terminal::attr($crate::terminal::Style::Err, $attr, &$msg)
    };
    ($attr:expr, $fmt:expr, $($arg:tt)+) => {
        status_attr_err!($attr, format!($fmt, $($arg)+))
    };
}
