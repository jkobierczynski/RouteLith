//! A small PDF writer for reports (architecture doc §21.11 H4): A4 pages
//! of text in the standard Helvetica fonts, lines, filled boxes and RGB
//! images (graphs rasterised with [`svg_to_rgb`](crate::svg_to_rgb)). No
//! fonts are embedded: the 14 standard fonts are in every PDF reader, and
//! text is limited to the Windows-1252 characters they cover (others are
//! replaced, see [`winansi`]).
//!
//! The output is PDF 1.4 with compressed content streams and a classic
//! cross-reference table, which every reader opens.

use std::fmt::Write as _;
use std::io::Write as _;

/// A4 in points.
pub const PAGE_WIDTH: f32 = 595.0;
pub const PAGE_HEIGHT: f32 = 842.0;

/// An RGB colour, 0–255 per channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    pub const BLACK: Rgb = Rgb(0, 0, 0);
    pub const GREY: Rgb = Rgb(100, 106, 115);
    pub const LINE: Rgb = Rgb(210, 213, 218);

    fn ops(self) -> String {
        let c = |v: u8| f32::from(v) / 255.0;
        format!("{} {} {}", num(c(self.0)), num(c(self.1)), num(c(self.2)))
    }
}

/// Helvetica or Helvetica-Bold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Font {
    Regular,
    Bold,
}

/// An image added with [`Pdf::image`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageId(usize);

#[derive(Debug)]
struct Image {
    width: u32,
    height: u32,
    /// zlib-compressed RGB rows.
    data: Vec<u8>,
}

/// One page's drawing, in points from the bottom left.
#[derive(Debug, Default)]
pub struct Page {
    ops: String,
    images: Vec<usize>,
}

/// A number as PDF writes it: at most two decimals, no exponent.
fn num(v: f32) -> String {
    let s = format!("{:.2}", if v.is_finite() { v } else { 0.0 });
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s.is_empty() || s == "-" || s == "-0" {
        "0".into()
    } else {
        s.to_string()
    }
}

impl Page {
    /// Text with its baseline at `y`.
    pub fn text(&mut self, x: f32, y: f32, size: f32, font: Font, color: Rgb, s: &str) {
        let f = match font {
            Font::Regular => "F1",
            Font::Bold => "F2",
        };
        let _ = writeln!(
            self.ops,
            "BT /{f} {} Tf {} rg {} {} Td ({}) Tj ET",
            num(size),
            color.ops(),
            num(x),
            num(y),
            escape(&winansi(s))
        );
    }

    pub fn line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, width: f32, color: Rgb) {
        let _ = writeln!(
            self.ops,
            "{} w {} RG {} {} m {} {} l S",
            num(width),
            color.ops(),
            num(x1),
            num(y1),
            num(x2),
            num(y2)
        );
    }

    /// A filled box with its bottom left at (`x`, `y`).
    pub fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: Rgb) {
        let _ = writeln!(
            self.ops,
            "{} rg {} {} {} {} re f",
            color.ops(),
            num(x),
            num(y),
            num(w),
            num(h)
        );
    }

    /// Draw an image into the box with its bottom left at (`x`, `y`).
    pub fn image(&mut self, id: ImageId, x: f32, y: f32, w: f32, h: f32) {
        if !self.images.contains(&id.0) {
            self.images.push(id.0);
        }
        let _ = writeln!(
            self.ops,
            "q {} 0 0 {} {} {} cm /Im{} Do Q",
            num(w),
            num(h),
            num(x),
            num(y),
            id.0
        );
    }
}

/// A document being written.
#[derive(Debug, Default)]
pub struct Pdf {
    pages: Vec<Page>,
    images: Vec<Image>,
}

impl Pdf {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a new page and draw on it.
    pub fn page(&mut self) -> &mut Page {
        self.pages.push(Page::default());
        self.pages.last_mut().expect("just pushed")
    }

    /// The page being drawn (a new one if there is none).
    pub fn current(&mut self) -> &mut Page {
        if self.pages.is_empty() {
            return self.page();
        }
        self.pages.last_mut().expect("not empty")
    }

    pub fn pages(&self) -> usize {
        self.pages.len()
    }

    /// Add an image of `width` × `height` RGB pixels (3 bytes each, rows
    /// top first).
    pub fn image(&mut self, width: u32, height: u32, rgb: &[u8]) -> Result<ImageId, String> {
        let want = u64::from(width) * u64::from(height) * 3;
        if width == 0 || height == 0 || rgb.len() as u64 != want {
            return Err(format!(
                "{width} × {height} RGB needs {want} bytes, got {}",
                rgb.len()
            ));
        }
        self.images.push(Image {
            width,
            height,
            data: deflate(rgb),
        });
        Ok(ImageId(self.images.len() - 1))
    }

    /// The finished file. `title` goes into the document information.
    pub fn finish(mut self, title: &str, created_ms: i64) -> Vec<u8> {
        if self.pages.is_empty() {
            self.page();
        }
        // Objects: 1 catalog, 2 pages, 3 info, 4 Helvetica, 5 bold, then
        // the images, then per page its page object and content stream.
        let n_images = self.images.len();
        let first_page = 6 + n_images;
        let page_obj = |i: usize| first_page + 2 * i;
        let mut out: Vec<u8> = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
        let mut offsets: Vec<usize> = Vec::new();
        let obj = |out: &mut Vec<u8>, offsets: &mut Vec<usize>, body: &[u8]| {
            offsets.push(out.len());
            let _ = writeln!(out, "{} 0 obj", offsets.len());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        };
        obj(&mut out, &mut offsets, b"<< /Type /Catalog /Pages 2 0 R >>");
        let kids: Vec<String> = (0..self.pages.len())
            .map(|i| format!("{} 0 R", page_obj(i)))
            .collect();
        obj(
            &mut out,
            &mut offsets,
            format!(
                "<< /Type /Pages /Kids [{}] /Count {} /MediaBox [0 0 {} {}] >>",
                kids.join(" "),
                self.pages.len(),
                num(PAGE_WIDTH),
                num(PAGE_HEIGHT)
            )
            .as_bytes(),
        );
        obj(
            &mut out,
            &mut offsets,
            format!(
                "<< /Title ({}) /Producer (Routelith) /CreationDate ({}) >>",
                escape(&winansi(title)),
                pdf_date(created_ms)
            )
            .as_bytes(),
        );
        for name in ["Helvetica", "Helvetica-Bold"] {
            obj(
                &mut out,
                &mut offsets,
                format!(
                    "<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>"
                )
                .as_bytes(),
            );
        }
        for im in &self.images {
            let mut body = format!(
                "<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /DeviceRGB \
                 /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
                im.width,
                im.height,
                im.data.len()
            )
            .into_bytes();
            body.extend_from_slice(&im.data);
            body.extend_from_slice(b"\nendstream");
            obj(&mut out, &mut offsets, &body);
        }
        for (i, p) in self.pages.iter().enumerate() {
            let xobjects: Vec<String> = p
                .images
                .iter()
                .map(|&k| format!("/Im{k} {} 0 R", 6 + k))
                .collect();
            obj(
                &mut out,
                &mut offsets,
                format!(
                    "<< /Type /Page /Parent 2 0 R /Contents {} 0 R /Resources << \
                     /Font << /F1 4 0 R /F2 5 0 R >> /XObject << {} >> >> >>",
                    page_obj(i) + 1,
                    xobjects.join(" ")
                )
                .as_bytes(),
            );
            let data = deflate(p.ops.as_bytes());
            let mut body = format!(
                "<< /Filter /FlateDecode /Length {} >>\nstream\n",
                data.len()
            )
            .into_bytes();
            body.extend_from_slice(&data);
            body.extend_from_slice(b"\nendstream");
            obj(&mut out, &mut offsets, &body);
        }
        let xref = out.len();
        let _ = write!(out, "xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1);
        for o in &offsets {
            let _ = writeln!(out, "{o:010} 00000 n ");
        }
        let _ = write!(
            out,
            "trailer\n<< /Size {} /Root 1 0 R /Info 3 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            offsets.len() + 1
        );
        out
    }
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = e.write_all(data);
    e.finish().unwrap_or_default()
}

/// `D:20261129213000Z`.
fn pdf_date(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let t = ms.rem_euclid(86_400_000) / 1000;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "D:{y:04}{m:02}{d:02}{:02}{:02}{:02}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
    )
}

/// `s` in Windows-1252, the encoding of the standard fonts: Latin-1 as
/// is, typographic dashes, quotes and bullets mapped, a few symbols
/// spelled out ("→" as "->", "−" as "-"), and anything else as "?".
pub fn winansi(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{20}'..='\u{7e}' | '\u{a0}'..='\u{ff}' => out.push(c as u8),
            '\t' => out.push(b' '),
            '–' => out.push(0x96),
            '—' => out.push(0x97),
            '‘' => out.push(0x91),
            '’' => out.push(0x92),
            '“' => out.push(0x93),
            '”' => out.push(0x94),
            '•' => out.push(0x95),
            '…' => out.push(0x85),
            '€' => out.push(0x80),
            '→' => out.extend_from_slice(b"->"),
            '←' => out.extend_from_slice(b"<-"),
            '−' => out.push(b'-'),
            '≥' => out.extend_from_slice(b">="),
            '≤' => out.extend_from_slice(b"<="),
            '◎' => out.push(b'*'),
            _ => out.push(b'?'),
        }
    }
    out
}

/// A PDF string body: `(`, `)` and `\` escaped, other bytes octal when not
/// printable ASCII.
fn escape(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'(' | b')' | b'\\' => {
                s.push('\\');
                s.push(b as char);
            }
            0x20..=0x7e => s.push(b as char),
            _ => {
                let _ = write!(s, "\\{b:03o}");
            }
        }
    }
    s
}

/// Advance widths of ASCII 32–126 in thousandths of the font size, from
/// the Adobe font metrics of Helvetica and Helvetica-Bold.
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
const HELVETICA_BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

/// Width of `s` in points at `size`.
pub fn text_width(s: &str, size: f32, font: Font) -> f32 {
    let table = match font {
        Font::Regular => &HELVETICA,
        Font::Bold => &HELVETICA_BOLD,
    };
    let units: u32 = winansi(s)
        .iter()
        .map(|&b| match b {
            32..=126 => u32::from(table[usize::from(b - 32)]),
            _ => 556,
        })
        .sum();
    units as f32 * size / 1000.0
}

/// `s` cut into lines no wider than `width` at `size`, at spaces (a word
/// longer than a line is cut).
pub fn wrap(s: &str, width: f32, size: f32, font: Font) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in s.split(' ') {
        let candidate = if line.is_empty() {
            word.to_string()
        } else {
            format!("{line} {word}")
        };
        if text_width(&candidate, size, font) <= width || line.is_empty() {
            line = candidate;
        } else {
            lines.push(std::mem::take(&mut line));
            line = word.to_string();
        }
        while text_width(&line, size, font) > width && line.chars().count() > 1 {
            // A word too long for a line: cut it where it fits.
            let mut cut = String::new();
            for c in line.chars() {
                cut.push(c);
                if text_width(&cut, size, font) > width {
                    cut.pop();
                    break;
                }
            }
            if cut.is_empty() {
                break;
            }
            let rest = line[cut.len()..].to_string();
            lines.push(cut);
            line = rest;
        }
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// A checker for tests (here and in other crates): every cross-reference
/// entry points at its object, the trailer's `startxref` at the table,
/// and the page count is as given. Returns the number of pages.
pub fn check(pdf: &[u8]) -> Result<usize, String> {
    // One char per byte, so offsets stay byte offsets.
    let text: String = pdf
        .iter()
        .map(|&b| if b.is_ascii() { b as char } else { '.' })
        .collect();
    if !pdf.starts_with(b"%PDF-1.") || !text.trim_end().ends_with("%%EOF") {
        return Err("no PDF header or %%EOF".into());
    }
    let sx = text.rfind("startxref\n").ok_or("no startxref")?;
    let xref: usize = text[sx + 10..]
        .lines()
        .next()
        .and_then(|l| l.trim().parse().ok())
        .ok_or("bad startxref")?;
    if !text.get(xref..).is_some_and(|t| t.starts_with("xref\n")) {
        return Err(format!("startxref {xref} is not the xref table"));
    }
    let mut lines = text[xref..].lines().skip(1);
    let count: usize = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|n| n.parse().ok())
        .ok_or("bad xref subsection")?;
    lines.next(); // object 0
    for n in 1..count {
        let off: usize = lines
            .next()
            .and_then(|l| l.get(..10))
            .and_then(|o| o.parse().ok())
            .ok_or(format!("bad xref entry {n}"))?;
        let want = format!("{n} 0 obj");
        if !text.get(off..).is_some_and(|t| t.starts_with(&want)) {
            return Err(format!("xref entry {n} does not point at its object"));
        }
    }
    let pages = text
        .split("/Type /Pages ")
        .nth(1)
        .and_then(|t| t.split("/Count ").nth(1))
        .and_then(|t| t.split(' ').next())
        .and_then(|n| n.parse().ok())
        .ok_or("no page count")?;
    Ok(pages)
}

// ---------- page flow ----------

/// Left and right margin, and the least room at the bottom.
pub const MARGIN: f32 = 40.0;

/// A page cursor for reports: text, tables and graphs flow down the page
/// and onto new ones, each with a numbered footer.
#[derive(Debug)]
pub struct Flow {
    pdf: Pdf,
    y: f32,
    footer: String,
}

impl Flow {
    pub fn new(footer: String) -> Self {
        let mut f = Self {
            pdf: Pdf::new(),
            y: 0.0,
            footer,
        };
        f.new_page();
        f
    }

    fn new_page(&mut self) {
        let n = self.pdf.pages() + 1;
        let footer = format!("{} · page {n}", self.footer);
        let p = self.pdf.page();
        p.text(MARGIN, 24.0, 7.5, Font::Regular, Rgb::GREY, &footer);
        self.y = PAGE_HEIGHT - MARGIN;
    }

    /// Room for `h` points, on a new page if this one is full. True if a
    /// page began.
    pub fn need(&mut self, h: f32) -> bool {
        if self.y - h < MARGIN {
            self.new_page();
            true
        } else {
            false
        }
    }

    /// A paragraph, wrapped to the page.
    pub fn text(&mut self, s: &str, size: f32, font: Font, color: Rgb) {
        for line in wrap(s, PAGE_WIDTH - 2.0 * MARGIN, size, font) {
            self.need(size * 1.35);
            self.y -= size * 1.35;
            self.pdf
                .current()
                .text(MARGIN, self.y + size * 0.3, size, font, color, &line);
        }
    }

    pub fn heading(&mut self, s: &str) {
        self.need(40.0);
        self.y -= 10.0;
        self.text(s, 13.0, Font::Bold, Rgb::BLACK);
        self.y -= 2.0;
    }

    pub fn gap(&mut self, h: f32) {
        self.y -= h;
    }

    /// A table: `widths` in points, the header row bold and repeated on
    /// each new page. Cells wrap.
    pub fn table(&mut self, widths: &[f32], header: &[&str], rows: &[Vec<String>], size: f32) {
        self.table_with(widths, header, rows, size, |_, _| Rgb::BLACK);
    }

    /// [`Flow::table`] with each cell's colour from `color(row, column)`.
    #[allow(clippy::cast_precision_loss)] // a few lines
    pub fn table_with(
        &mut self,
        widths: &[f32],
        header: &[&str],
        rows: &[Vec<String>],
        size: f32,
        color: impl Fn(usize, usize) -> Rgb,
    ) {
        let line_h = size * 1.3;
        let head: Vec<String> = header.iter().map(|s| (*s).to_string()).collect();
        // Height of a row, and the row as lines per cell.
        let layout = |cells: &[String], font: Font| {
            let wrapped: Vec<Vec<String>> = cells
                .iter()
                .zip(widths)
                .map(|(c, w)| wrap(c, w - 4.0, size, font))
                .collect();
            let lines = wrapped.iter().map(Vec::len).max().unwrap_or(1).max(1);
            (lines as f32 * line_h + 3.0, wrapped)
        };
        let draw =
            |f: &mut Flow, h: f32, wrapped: &[Vec<String>], font: Font, row: Option<usize>| {
                let top = f.y;
                let mut x = MARGIN;
                for (col, (cell, w)) in wrapped.iter().zip(widths).enumerate() {
                    let c = row.map_or(Rgb::BLACK, |r| color(r, col));
                    for (i, l) in cell.iter().enumerate() {
                        let y = top - (i as f32 + 1.0) * line_h + size * 0.25;
                        f.pdf.current().text(x, y, size, font, c, l);
                    }
                    x += w;
                }
                f.y -= h;
                let y = f.y + 1.0;
                f.pdf
                    .current()
                    .line(MARGIN, y, PAGE_WIDTH - MARGIN, y, 0.4, Rgb::LINE);
            };
        let (head_h, head_cells) = layout(&head, Font::Bold);
        self.need(head_h + line_h * 2.0);
        draw(self, head_h, &head_cells, Font::Bold, None);
        for (r, cells) in rows.iter().enumerate() {
            let (h, wrapped) = layout(cells, Font::Regular);
            if self.need(h) {
                draw(self, head_h, &head_cells, Font::Bold, None);
            }
            draw(self, h, &wrapped, Font::Regular, Some(r));
        }
    }

    /// A graph, full width; its title is drawn in it.
    #[allow(clippy::cast_precision_loss)] // pixel sizes
    pub fn image(&mut self, svg: &str) -> Result<(), String> {
        let (w, h, rgb) = crate::svg_to_rgb(svg, 2.0)?;
        let id = self.pdf.image(w, h, &rgb)?;
        let width = PAGE_WIDTH - 2.0 * MARGIN;
        let height = width * h as f32 / w as f32;
        self.need(height + 8.0);
        self.y -= height;
        self.pdf.current().image(id, MARGIN, self.y, width, height);
        self.gap(8.0);
        Ok(())
    }

    /// The file.
    pub fn finish(self, title: &str, created_ms: i64) -> Vec<u8> {
        self.pdf.finish(title, created_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_with_text_lines_and_an_image_is_well_formed() {
        let mut pdf = Pdf::new();
        let img = pdf.image(2, 1, &[255, 0, 0, 0, 0, 255]).unwrap();
        let p = pdf.page();
        p.text(
            40.0,
            800.0,
            16.0,
            Font::Bold,
            Rgb::BLACK,
            "Evidence (hop 3) → ISP",
        );
        p.line(40.0, 790.0, 555.0, 790.0, 0.5, Rgb::LINE);
        p.rect(40.0, 700.0, 100.0, 20.0, Rgb(230, 240, 255));
        p.image(img, 40.0, 500.0, 200.0, 100.0);
        pdf.page()
            .text(40.0, 800.0, 10.0, Font::Regular, Rgb::GREY, "page 2");
        let bytes = pdf.finish("Evidence", 1_795_987_800_000);
        assert_eq!(check(&bytes), Ok(2));
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("/CreationDate (D:20261129213000Z)"), "{text}");
        assert!(text.contains("/Im0 6 0 R"));
        assert!(text.contains("/BaseFont /Helvetica-Bold"));
    }

    #[test]
    fn text_is_encoded_and_escaped_for_the_standard_fonts() {
        assert_eq!(winansi("a–b → c"), b"a\x96b -> c".to_vec());
        assert_eq!(winansi("p90−p10 ≥ 5 ✓"), b"p90-p10 >= 5 ?".to_vec());
        assert_eq!(escape(b"(a\\b) \x96"), "\\(a\\\\b\\) \\226");
    }

    #[test]
    fn widths_and_wrapping() {
        assert!((text_width("Hello", 10.0, Font::Regular) - 22.78).abs() < 0.01);
        assert!(text_width("Hello", 10.0, Font::Bold) > text_width("Hello", 10.0, Font::Regular));
        let lines = wrap("one two three four five six", 60.0, 10.0, Font::Regular);
        assert!(lines.len() > 1, "{lines:?}");
        assert!(
            lines
                .iter()
                .all(|l| text_width(l, 10.0, Font::Regular) <= 60.0)
        );
        assert_eq!(lines.join(" "), "one two three four five six");
        let long = wrap("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 50.0, 10.0, Font::Regular);
        assert!(long.len() > 1 && long.concat().len() == 30, "{long:?}");
    }

    #[test]
    fn numbers_are_short_and_never_exponents() {
        assert_eq!(num(1.0), "1");
        assert_eq!(num(0.5), "0.5");
        assert_eq!(num(841.889), "841.89");
        assert_eq!(num(-0.001), "0");
        assert_eq!(num(f32::NAN), "0");
    }

    #[test]
    fn a_bad_image_is_refused() {
        assert!(Pdf::new().image(2, 2, &[0; 5]).is_err());
        assert!(Pdf::new().image(0, 2, &[]).is_err());
    }
}
