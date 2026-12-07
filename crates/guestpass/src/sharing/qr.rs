//! An invitation link as a QR code, to open a guestpass on another device.
use anyhow::{Result, ensure};
use qrcode::{Color, EcLevel, QrCode};

/// A QR code as a square of modules, row by row. `true` is dark.
pub(super) struct Qr {
    pub size: usize,
    pub dark: Vec<bool>,
}

/// The blank border a QR code needs on every side, in modules.
const QUIET: usize = 4;

/// The longest text encoded: an invitation link is a few hundred bytes.
const MAX_TEXT: usize = 2048;

pub(super) fn encode(text: &str) -> Result<Qr> {
    ensure!(
        !text.is_empty() && text.len() <= MAX_TEXT,
        "nothing to encode, or too much"
    );
    // The lowest correction level keeps the code small enough for a
    // terminal; it is shown on a screen, not printed on something that wears.
    let code = QrCode::with_error_correction_level(text, EcLevel::L)
        .map_err(|e| anyhow::anyhow!("QR code: {e:?}"))?;
    Ok(Qr {
        size: code.width(),
        dark: code
            .to_colors()
            .into_iter()
            .map(|c| c == Color::Dark)
            .collect(),
    })
}

impl Qr {
    fn at(&self, x: isize, y: isize) -> bool {
        let n = self.size as isize;
        x >= 0 && y >= 0 && x < n && y < n && self.dark[(y * n + x) as usize]
    }
    /// How wide a terminal must be to show the code.
    pub fn columns(&self) -> usize {
        self.size + 2 * QUIET
    }
    /// Whether a terminal of this width shows the code whole. A wider
    /// code wraps and cannot be scanned. With no width known, as when the
    /// output goes to a file, it fits.
    pub fn fits(&self, columns: Option<usize>) -> bool {
        columns.is_none_or(|columns| columns >= self.columns())
    }
    /// For a terminal: two rows of modules per line, black on white
    /// whatever the terminal's own colours, with the quiet border.
    pub fn terminal(&self) -> String {
        const QUIET: isize = super::qr::QUIET as isize;
        let n = self.size as isize;
        let mut out = String::new();
        let mut y = -QUIET;
        while y < n + QUIET {
            out.push_str("\x1b[47m\x1b[30m");
            for x in -QUIET..n + QUIET {
                out.push(match (self.at(x, y), self.at(x, y + 1)) {
                    (true, true) => '\u{2588}',
                    (true, false) => '\u{2580}',
                    (false, true) => '\u{2584}',
                    (false, false) => ' ',
                });
            }
            out.push_str("\x1b[0m\n");
            y += 2;
        }
        out
    }
    /// For the dashboard: one character per module.
    pub fn modules(&self) -> String {
        self.dark
            .iter()
            .map(|d| if *d { '1' } else { '0' })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn an_invitation_link_fits_a_terminal() {
        let link = format!("https://guest.tenuo.ai/#guestpass2:{}", "A".repeat(320));
        let qr = encode(&link).unwrap();
        assert_eq!(qr.dark.len(), qr.size * qr.size);
        assert!(qr.size <= 73, "{} modules", qr.size);
        // The three finder patterns: dark corners, and none bottom right.
        let n = qr.size as isize;
        assert!(qr.at(0, 0) && qr.at(n - 1, 0) && qr.at(0, n - 1));
        assert!(qr.at(3, 3) && !qr.at(1, 1));
        let text = qr.terminal();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), (qr.size + 8).div_ceil(2));
        // Every line is the code and its border wide, and fits 80 columns.
        let width = |l: &&str| {
            l.replace("\x1b[47m\x1b[30m", "")
                .replace("\x1b[0m", "")
                .chars()
                .count()
        };
        assert!(lines.iter().all(|l| width(l) == qr.columns()));
        assert!(qr.columns() <= 80);
        assert!(qr.fits(None) && qr.fits(Some(80)) && qr.fits(Some(qr.columns())));
        assert!(!qr.fits(Some(qr.columns() - 1)));
        // The first two lines are border alone.
        assert!(
            lines[..2]
                .iter()
                .all(|l| !l.contains(['\u{2588}', '\u{2580}', '\u{2584}']))
        );
        assert_eq!(qr.modules().len(), qr.size * qr.size);
    }
    #[test]
    fn empty_and_oversized_text_is_refused() {
        assert!(encode("").is_err());
        assert!(encode(&"x".repeat(MAX_TEXT + 1)).is_err());
    }
}
