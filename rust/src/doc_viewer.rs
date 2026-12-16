//! Air-Gapped In-Memory Document Renderer (Powered by ArtCraft `craft-libs` & `hayro`)
//!
//! Parses and renders `.docx`, `.rtf`, `.xlsx`/`.xlsm`, `.pptx`, and `.pdf`
//! payloads strictly inside volatile RAM without ever writing temporary files
//! to disk or launching external office/viewer applications.

use std::sync::Arc;

use craft_pptx::{MediaId, Shape, ShapeKind};
use craft_wordmodel::{Block as WordBlock, InlineObject, Paragraph as WordParagraph};
use craft_xlsx::{CellValue, Document as XlsxDocument, Limits as XlsxLimits};
use hayro::vello_cpu::color::palette::css::WHITE;
use hayro::{RenderCache, RenderSettings};
use hayro_interpret::InterpreterSettings;
use hayro_syntax::Pdf;
use zeroize::Zeroize;

const MAX_DOC_BLOCKS: usize = 2_000;
const MAX_SHEET_ROWS: usize = 400;
const MAX_SHEET_COLS: usize = 32;
const MAX_INLINE_IMAGE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct DocTextRun {
    pub text: String,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strikethrough: bool,
    pub font_size_pt: f32,
}

#[derive(Debug, Clone)]
pub struct DocBlock {
    /// One of: "heading", "paragraph", "list_item", "table", "image", "slide_header", "divider"
    pub block_type: String,
    pub level: u8,
    pub runs: Vec<DocTextRun>,
    pub table_rows: Vec<Vec<String>>,
    pub image_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct SpreadsheetSheet {
    pub name: String,
    pub rows: Vec<Vec<String>>,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct RenderedDocument {
    /// One of: "word", "spreadsheet", "presentation", "pdf", "unsupported"
    pub kind: String,
    pub title: String,
    pub engine: String,
    pub page_count: u32,
    pub blocks: Vec<DocBlock>,
    pub sheets: Vec<SpreadsheetSheet>,
}

/// Inspect file extension, MIME type, and magic bytes to determine whether
/// YataVault can render this file natively inside volatile RAM.
pub fn render_document_in_memory(
    filename: &str,
    mime_type: &str,
    bytes: &[u8],
) -> Result<RenderedDocument, String> {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();

    if ext == "docx"
        || mime_type == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    {
        return render_docx(filename, bytes);
    }

    if ext == "rtf" || mime_type == "application/rtf" || bytes.starts_with(b"{\\rtf") {
        return render_rtf(filename, bytes);
    }

    if ext == "xlsx"
        || ext == "xlsm"
        || mime_type == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    {
        return render_xlsx(filename, bytes);
    }

    if ext == "pptx"
        || mime_type == "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    {
        return render_pptx(filename, bytes);
    }

    if ext == "pdf" || mime_type == "application/pdf" || bytes.starts_with(b"%PDF-") {
        return render_pdf_overview(filename, bytes);
    }

    Ok(RenderedDocument {
        kind: "unsupported".to_string(),
        title: filename.to_string(),
        engine: "raw-ram-buffer".to_string(),
        page_count: 0,
        blocks: Vec::new(),
        sheets: Vec::new(),
    })
}

/// Render a single 0-based PDF page into an in-memory PNG buffer using Hayro (pure Rust).
pub fn render_pdf_page_png(bytes: &[u8], page_index: u32, scale: f32) -> Result<Vec<u8>, String> {
    let owned = Arc::new(bytes.to_vec());
    let pdf = Pdf::new(owned).map_err(|e| format!("PDF parse error: {e:?}"))?;
    let pages = pdf.pages();
    let idx = page_index as usize;
    let page = pages
        .get(idx)
        .ok_or_else(|| format!("PDF page {page_index} out of range (total {})", pages.len()))?;

    let clamped_scale = scale.clamp(0.75, 3.0);
    let cache = RenderCache::new();
    let interpreter_settings = InterpreterSettings::default();
    let render_settings = RenderSettings {
        x_scale: clamped_scale,
        y_scale: clamped_scale,
        width: None,
        height: None,
        bg_color: WHITE,
    };

    let pixmap = hayro::render(page, &cache, &interpreter_settings, &render_settings);
    let width = u32::from(pixmap.width());
    let height = u32::from(pixmap.height());
    let rgba_pixels = pixmap.take_unpremultiplied();

    let mut raw_rgba = Vec::with_capacity(rgba_pixels.len() * 4);
    for px in rgba_pixels {
        raw_rgba.push(px.r);
        raw_rgba.push(px.g);
        raw_rgba.push(px.b);
        raw_rgba.push(px.a);
    }

    let mut png_out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png_out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("PNG header encode error: {e}"))?;
        writer
            .write_image_data(&raw_rgba)
            .map_err(|e| format!("PNG pixel encode error: {e}"))?;
    }
    raw_rgba.zeroize();
    Ok(png_out)
}

fn render_pdf_overview(filename: &str, bytes: &[u8]) -> Result<RenderedDocument, String> {
    let owned = Arc::new(bytes.to_vec());
    let pdf = Pdf::new(owned).map_err(|e| format!("PDF parse error: {e:?}"))?;
    let page_count = pdf.pages().len() as u32;
    let first_page = if page_count > 0 {
        Some(render_pdf_page_png(bytes, 0, 1.5)?)
    } else {
        None
    };

    let mut blocks = Vec::new();
    if let Some(png_bytes) = first_page {
        blocks.push(DocBlock {
            block_type: "image".to_string(),
            level: 1,
            runs: Vec::new(),
            table_rows: Vec::new(),
            image_bytes: Some(png_bytes),
        });
    }

    Ok(RenderedDocument {
        kind: "pdf".to_string(),
        title: filename.to_string(),
        engine: "ArtCraft / Hayro Pure-Rust PDF (RAM-only)".to_string(),
        page_count,
        blocks,
        sheets: Vec::new(),
    })
}

fn render_docx(filename: &str, bytes: &[u8]) -> Result<RenderedDocument, String> {
    let doc = craft_docx::read(bytes).map_err(|e| format!("DOCX parse error: {e}"))?;
    let mut blocks = Vec::new();

    for block in &doc.body {
        if blocks.len() >= MAX_DOC_BLOCKS {
            break;
        }
        match block.as_ref() {
            WordBlock::Para(para) => {
                push_word_paragraph(para, &doc.media, &mut blocks);
            }
            WordBlock::Table(table) => {
                let mut rows = Vec::new();
                for row in &table.rows {
                    let mut cells = Vec::new();
                    for cell in &row.cells {
                        let cell_text = cell
                            .blocks
                            .iter()
                            .filter_map(|b| b.as_para().map(|p| p.plain_text().trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join("\n");
                        cells.push(cell_text);
                    }
                    if !cells.is_empty() {
                        rows.push(cells);
                    }
                }
                if !rows.is_empty() {
                    blocks.push(DocBlock {
                        block_type: "table".to_string(),
                        level: 0,
                        runs: Vec::new(),
                        table_rows: rows,
                        image_bytes: None,
                    });
                }
            }
        }
    }

    let title = if !doc.core.title.trim().is_empty() {
        doc.core.title.trim().to_string()
    } else {
        filename.to_string()
    };

    Ok(RenderedDocument {
        kind: "word".to_string(),
        title,
        engine: "ArtCraft craft-docx (RAM-only)".to_string(),
        page_count: 1,
        blocks,
        sheets: Vec::new(),
    })
}

fn push_word_paragraph(
    para: &WordParagraph,
    media: &std::collections::BTreeMap<String, Arc<Vec<u8>>>,
    out: &mut Vec<DocBlock>,
) {
    let mut runs = Vec::new();
    let mut offset = 0usize;

    for run in &para.runs {
        let end = (offset + run.len).min(para.text.len());
        if let Some(slice) = para.text.get(offset..end) {
            let clean: String = slice
                .chars()
                .filter(|&c| c != craft_wordmodel::para::OBJ)
                .collect();
            if !clean.is_empty() {
                let underline = run
                    .props
                    .underline
                    .map(|u| u != craft_wordmodel::props::Underline::None)
                    .unwrap_or(false);
                runs.push(DocTextRun {
                    text: clean,
                    bold: run.props.bold.unwrap_or(false),
                    italic: run.props.italic.unwrap_or(false),
                    underline,
                    strikethrough: run.props.strike.unwrap_or(false)
                        || run.props.double_strike.unwrap_or(false),
                    font_size_pt: run.props.size.unwrap_or(0.0),
                });
            }
        }
        offset = end;
    }

    if runs.is_empty() {
        let fallback = para.plain_text();
        if !fallback.trim().is_empty() {
            runs.push(DocTextRun {
                text: fallback,
                bold: false,
                italic: false,
                underline: false,
                strikethrough: false,
                font_size_pt: 0.0,
            });
        }
    }

    let heading_level = detect_word_heading_level(para);
    let is_list = para.props.numbering.is_some();

    if !runs.is_empty() {
        let (block_type, level) = if let Some(lvl) = heading_level {
            ("heading".to_string(), lvl)
        } else if is_list {
            (
                "list_item".to_string(),
                para.props.numbering.map(|n| n.level).unwrap_or(0),
            )
        } else {
            ("paragraph".to_string(), 0)
        };

        out.push(DocBlock {
            block_type,
            level,
            runs,
            table_rows: Vec::new(),
            image_bytes: None,
        });
    }

    for obj in &para.objects {
        if out.len() >= MAX_DOC_BLOCKS {
            break;
        }
        if let InlineObject::Image {
            media: media_key, ..
        } = obj
        {
            if let Some(img) = media.get(media_key) {
                if !img.is_empty() && img.len() <= MAX_INLINE_IMAGE_BYTES {
                    out.push(DocBlock {
                        block_type: "image".to_string(),
                        level: 0,
                        runs: Vec::new(),
                        table_rows: Vec::new(),
                        image_bytes: Some((**img).clone()),
                    });
                }
            }
        }
    }
}

fn detect_word_heading_level(para: &WordParagraph) -> Option<u8> {
    if let Some(lvl) = para.props.outline_level {
        return Some((lvl + 1).clamp(1, 6));
    }
    let style = para.props.style.as_deref()?.to_ascii_lowercase();
    if style == "title" {
        return Some(1);
    }
    if style == "subtitle" {
        return Some(2);
    }
    if let Some(rest) = style.strip_prefix("heading") {
        if let Ok(n) = rest.trim().parse::<u8>() {
            return Some(n.clamp(1, 6));
        }
    }
    None
}

fn render_rtf(filename: &str, bytes: &[u8]) -> Result<RenderedDocument, String> {
    let doc = craft_rtf::read(bytes).map_err(|e| format!("RTF parse error: {e}"))?;
    let mut blocks = Vec::new();

    for block in doc.blocks {
        if blocks.len() >= MAX_DOC_BLOCKS {
            break;
        }
        match block {
            craft_rtf::Block::Para(p) => {
                let runs: Vec<DocTextRun> = p
                    .runs
                    .into_iter()
                    .filter(|r| !r.text.is_empty())
                    .map(|r| DocTextRun {
                        text: r.text,
                        bold: r.fmt.bold,
                        italic: r.fmt.italic,
                        underline: r.fmt.underline,
                        strikethrough: r.fmt.strike,
                        font_size_pt: r.fmt.half_points.map(|hp| hp as f32 / 2.0).unwrap_or(0.0),
                    })
                    .collect();
                if !runs.is_empty() {
                    let (block_type, level) = match p.outline_level {
                        Some(lvl) => ("heading".to_string(), (lvl + 1).clamp(1, 6)),
                        None => ("paragraph".to_string(), 0),
                    };
                    blocks.push(DocBlock {
                        block_type,
                        level,
                        runs,
                        table_rows: Vec::new(),
                        image_bytes: None,
                    });
                }
            }
            craft_rtf::Block::Table(t) => {
                let rows: Vec<Vec<String>> = t
                    .rows
                    .into_iter()
                    .map(|row| {
                        row.into_iter()
                            .map(|cell| {
                                cell.paras
                                    .iter()
                                    .map(|p| p.text())
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            })
                            .collect()
                    })
                    .collect();
                if !rows.is_empty() {
                    blocks.push(DocBlock {
                        block_type: "table".to_string(),
                        level: 0,
                        runs: Vec::new(),
                        table_rows: rows,
                        image_bytes: None,
                    });
                }
            }
        }
    }

    Ok(RenderedDocument {
        kind: "word".to_string(),
        title: filename.to_string(),
        engine: "ArtCraft craft-rtf (RAM-only)".to_string(),
        page_count: 1,
        blocks,
        sheets: Vec::new(),
    })
}

fn render_xlsx(filename: &str, bytes: &[u8]) -> Result<RenderedDocument, String> {
    let doc = XlsxDocument::read(bytes, &XlsxLimits::default())
        .map_err(|e| format!("XLSX parse error: {e}"))?;

    let mut sheets = Vec::new();
    for (idx, sheet_entry) in doc.workbook.sheets.iter().enumerate() {
        let Some(Some(ws)) = doc.worksheets.get(idx) else {
            continue;
        };

        let mut max_col = 0usize;
        for row in ws.rows.iter().take(MAX_SHEET_ROWS) {
            for cell in &row.cells {
                let col = cell.at.col as usize;
                if col < MAX_SHEET_COLS {
                    max_col = max_col.max(col + 1);
                }
            }
        }
        let col_count = max_col.max(1);
        let truncated = ws.rows.len() > MAX_SHEET_ROWS;

        let mut grid_rows = Vec::with_capacity(ws.rows.len().min(MAX_SHEET_ROWS));
        for row in ws.rows.iter().take(MAX_SHEET_ROWS) {
            let mut line = vec![String::new(); col_count];
            for cell in &row.cells {
                let col = cell.at.col as usize;
                if col >= col_count {
                    continue;
                }
                line[col] = format_xlsx_cell(&cell.value, &doc.shared_strings);
            }
            if line.iter().any(|c| !c.is_empty()) {
                grid_rows.push(line);
            }
        }

        sheets.push(SpreadsheetSheet {
            name: sheet_entry.name.clone(),
            rows: grid_rows,
            truncated,
        });
    }

    Ok(RenderedDocument {
        kind: "spreadsheet".to_string(),
        title: filename.to_string(),
        engine: "ArtCraft craft-xlsx (RAM-only)".to_string(),
        page_count: sheets.len() as u32,
        blocks: Vec::new(),
        sheets,
    })
}

fn format_xlsx_cell(val: &CellValue, shared: &[craft_xlsx::StringItem]) -> String {
    match val {
        CellValue::Empty => String::new(),
        CellValue::Number(n) => {
            if n.fract() == 0.0 && n.abs() < 1e15 {
                format!("{:.0}", n)
            } else {
                n.to_string()
            }
        }
        CellValue::Shared(idx) => shared
            .get(*idx as usize)
            .map(|s| s.text.to_string())
            .unwrap_or_default(),
        CellValue::Text(s) => s.to_string(),
        CellValue::Inline(s) => s.text.to_string(),
        CellValue::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        CellValue::Error(e) => format!("{e:?}"),
        CellValue::Date(d) => d.clone(),
        CellValue::Invalid(s) => s.clone(),
    }
}

fn render_pptx(filename: &str, bytes: &[u8]) -> Result<RenderedDocument, String> {
    let pres = craft_pptx::import(bytes, &craft_pptx::Plain)
        .map_err(|e| format!("PPTX parse error: {e}"))?;

    let mut media_map: std::collections::HashMap<MediaId, Arc<Vec<u8>>> =
        std::collections::HashMap::new();
    for item in &pres.media {
        if !item.data.is_empty() && item.data.len() <= MAX_INLINE_IMAGE_BYTES {
            media_map.insert(item.id, item.data.clone());
        }
    }

    let mut blocks = Vec::new();
    for (idx, slide) in pres.slides.iter().enumerate() {
        if blocks.len() >= MAX_DOC_BLOCKS {
            break;
        }
        let slide_num = (idx + 1) as u8;
        let header_label = if slide.name.trim().is_empty() {
            format!("Slide {}", idx + 1)
        } else {
            format!("Slide {} - {}", idx + 1, slide.name.trim())
        };
        blocks.push(DocBlock {
            block_type: "slide_header".to_string(),
            level: slide_num,
            runs: vec![DocTextRun {
                text: header_label,
                bold: true,
                italic: false,
                underline: false,
                strikethrough: false,
                font_size_pt: 16.0,
            }],
            table_rows: Vec::new(),
            image_bytes: None,
        });

        for shape in &slide.shapes {
            collect_pptx_shape(shape, &media_map, &mut blocks);
        }

        let notes = slide.notes.text();
        if !notes.trim().is_empty() && blocks.len() < MAX_DOC_BLOCKS {
            blocks.push(DocBlock {
                block_type: "paragraph".to_string(),
                level: 0,
                runs: vec![DocTextRun {
                    text: format!("Speaker Notes: {}", notes.trim()),
                    bold: false,
                    italic: true,
                    underline: false,
                    strikethrough: false,
                    font_size_pt: 12.0,
                }],
                table_rows: Vec::new(),
                image_bytes: None,
            });
        }
    }

    Ok(RenderedDocument {
        kind: "presentation".to_string(),
        title: filename.to_string(),
        engine: "ArtCraft craft-pptx (RAM-only)".to_string(),
        page_count: pres.slides.len() as u32,
        blocks,
        sheets: Vec::new(),
    })
}

fn collect_pptx_shape(
    shape: &Shape,
    media: &std::collections::HashMap<MediaId, Arc<Vec<u8>>>,
    out: &mut Vec<DocBlock>,
) {
    if out.len() >= MAX_DOC_BLOCKS || shape.hidden {
        return;
    }

    if let Some(ref body) = shape.text {
        let txt = body.text();
        if !txt.trim().is_empty() {
            let is_title = shape
                .ph
                .as_ref()
                .map(|p| {
                    matches!(
                        p.kind,
                        craft_pptx::PhType::Title | craft_pptx::PhType::CtrTitle
                    )
                })
                .unwrap_or(false);
            out.push(DocBlock {
                block_type: if is_title { "heading" } else { "paragraph" }.to_string(),
                level: if is_title { 2 } else { 0 },
                runs: vec![DocTextRun {
                    text: txt.trim().to_string(),
                    bold: is_title,
                    italic: false,
                    underline: false,
                    strikethrough: false,
                    font_size_pt: if is_title { 18.0 } else { 14.0 },
                }],
                table_rows: Vec::new(),
                image_bytes: None,
            });
        }
    }

    match &shape.kind {
        ShapeKind::Table(tbl) => {
            let rows: Vec<Vec<String>> = tbl
                .rows
                .iter()
                .map(|r| {
                    r.cells
                        .iter()
                        .filter(|c| !c.is_covered())
                        .map(|c| c.text.text().trim().to_string())
                        .collect()
                })
                .filter(|r: &Vec<String>| !r.is_empty())
                .collect();
            if !rows.is_empty() {
                out.push(DocBlock {
                    block_type: "table".to_string(),
                    level: 0,
                    runs: Vec::new(),
                    table_rows: rows,
                    image_bytes: None,
                });
            }
        }
        ShapeKind::Picture { fill } => {
            if let Some(img) = media.get(&fill.media) {
                out.push(DocBlock {
                    block_type: "image".to_string(),
                    level: 0,
                    runs: Vec::new(),
                    table_rows: Vec::new(),
                    image_bytes: Some((**img).clone()),
                });
            }
        }
        ShapeKind::Group { children, .. } => {
            for child in children {
                collect_pptx_shape(child, media, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_wordmodel::{para_block, CharProps, Document as WordDoc, Paragraph};

    #[test]
    fn renders_docx_strictly_in_memory_via_craft_docx() {
        let mut doc = WordDoc::default();
        let mut heading = Paragraph::with_text("Incident Chain of Custody", CharProps::default());
        heading.props.outline_level = Some(0);
        let body = Paragraph::with_text(
            "Decrypted strictly inside volatile RAM via ArtCraft craft-docx.",
            CharProps {
                bold: Some(true),
                ..Default::default()
            },
        );
        doc.body.push(para_block(heading));
        doc.body.push(para_block(body));

        let docx_bytes = craft_docx::write(&doc).expect("write docx");
        let rendered = render_document_in_memory(
            "report.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            &docx_bytes,
        )
        .expect("render docx");

        assert_eq!(rendered.kind, "word");
        assert!(rendered.engine.contains("craft-docx"));
        assert_eq!(rendered.blocks.len(), 2);
        assert_eq!(rendered.blocks[0].block_type, "heading");
        assert_eq!(rendered.blocks[0].level, 1);
        assert_eq!(rendered.blocks[0].runs[0].text, "Incident Chain of Custody");
        assert_eq!(rendered.blocks[1].block_type, "paragraph");
        assert!(rendered.blocks[1].runs[0].bold);
    }

    #[test]
    fn renders_rtf_strictly_in_memory_via_craft_rtf() {
        let rtf = br"{\rtf1\ansi\pard\outlinelevel0 Confidential {\b Evidence} Log\par}";
        let rendered = render_document_in_memory("case.rtf", "application/rtf", rtf).unwrap();
        assert_eq!(rendered.kind, "word");
        assert_eq!(rendered.blocks.len(), 1);
        assert_eq!(rendered.blocks[0].block_type, "heading");
        assert!(rendered.blocks[0]
            .runs
            .iter()
            .any(|r| r.bold && r.text.contains("Evidence")));
    }

    #[test]
    fn renders_pdf_page_to_png_in_memory_via_hayro() {
        let minimal_pdf = b"%PDF-1.4\n\
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R >> endobj\n\
4 0 obj << /Length 44 >> stream\n\
0.1 0.5 0.9 rg 10 10 180 80 re f\n\
endstream endobj\n\
xref\n\
0 5\n\
0000000000 65535 f \n\
0000000009 00000 n \n\
0000000058 00000 n \n\
0000000115 00000 n \n\
0000000196 00000 n \n\
trailer << /Size 5 /Root 1 0 R >>\n\
startxref\n\
290\n\
%%EOF";

        let rendered =
            render_document_in_memory("brief.pdf", "application/pdf", minimal_pdf).unwrap();
        assert_eq!(rendered.kind, "pdf");
        assert_eq!(rendered.page_count, 1);
        let png = rendered.blocks[0]
            .image_bytes
            .as_ref()
            .expect("rendered PNG page");
        assert_eq!(&png[..8], &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
    }
}
