//! Zero-dependency read-only static threat inspector for PDF, Office OOXML, and SVG documents.

/// Finding emitted by the document inspector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocFinding {
    pub rule_id: &'static str,
    /// `"suspicious"` or `"heuristic"`.
    pub severity: &'static str,
    pub description: &'static str,
}

/// Inspect raw document bytes (PDF, OOXML `.docx`/`.xlsx`/`.pptx`, or SVG) without extracting to disk.
pub fn inspect_document_bytes(file_name: &str, bytes: &[u8]) -> Vec<DocFinding> {
    let mut out = Vec::new();
    let lower_name = file_name.to_ascii_lowercase();

    // 1. PDF static action/script inspector
    if bytes.starts_with(b"%PDF-") || lower_name.ends_with(".pdf") {
        let checks: &[(&[u8], &'static str, &'static str, &'static str)] = &[
            (
                b"/JavaScript",
                "DOC-PDF-JS",
                "suspicious",
                "PDF contains embedded /JavaScript action",
            ),
            (
                b"/JS",
                "DOC-PDF-JS",
                "suspicious",
                "PDF contains embedded /JS action",
            ),
            (
                b"/OpenAction",
                "DOC-PDF-OPENACTION",
                "heuristic",
                "PDF triggers automatic /OpenAction on open",
            ),
            (
                b"/Launch",
                "DOC-PDF-LAUNCH",
                "suspicious",
                "PDF contains /Launch command execution action",
            ),
            (
                b"/EmbeddedFile",
                "DOC-PDF-EMBED",
                "heuristic",
                "PDF carries an /EmbeddedFile attachment",
            ),
        ];
        for &(needle, rule_id, severity, desc) in checks {
            if contains_bytes(bytes, needle)
                && !out.iter().any(|f: &DocFinding| f.rule_id == rule_id)
            {
                out.push(DocFinding {
                    rule_id,
                    severity,
                    description: desc,
                });
            }
        }
        return out;
    }

    // 2. Office OOXML (ZIP container with macro/ActiveX/external-template entry names)
    let is_ooxml_ext = lower_name.ends_with(".docx")
        || lower_name.ends_with(".xlsx")
        || lower_name.ends_with(".pptx")
        || lower_name.ends_with(".docm")
        || lower_name.ends_with(".xlsm");
    if is_ooxml_ext && bytes.starts_with(b"PK\x03\x04") {
        if contains_bytes(bytes, b"vbaProject.bin") {
            out.push(DocFinding {
                rule_id: "DOC-OOXML-MACRO",
                severity: "suspicious",
                description: "Office document contains embedded VBA macros (vbaProject.bin)",
            });
        }
        if contains_bytes(bytes, b"xl/macrosheets/") {
            out.push(DocFinding {
                rule_id: "DOC-OOXML-XLM",
                severity: "suspicious",
                description: "Excel workbook contains legacy XLM macro sheet",
            });
        }
        if contains_bytes(bytes, b"activeX/") {
            out.push(DocFinding {
                rule_id: "DOC-OOXML-ACTIVEX",
                severity: "heuristic",
                description: "Office document embeds ActiveX controls",
            });
        }
        return out;
    }

    // 3. SVG active-content / XXE inspector
    if lower_name.ends_with(".svg") {
        let lower_txt = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        if lower_txt.contains("<script")
            || lower_txt.contains("onload=")
            || lower_txt.contains("onerror=")
        {
            out.push(DocFinding {
                rule_id: "DOC-SVG-SCRIPT",
                severity: "suspicious",
                description: "SVG contains executable script or event handler (XSS risk)",
            });
        }
        if lower_txt.contains("<!entity") {
            out.push(DocFinding {
                rule_id: "DOC-SVG-XXE",
                severity: "suspicious",
                description: "SVG defines XML <!ENTITY> declaration (XXE risk)",
            });
        }
        return out;
    }

    // 4. AndroidManifest.xml security flags
    if lower_name.ends_with("androidmanifest.xml") {
        let lower_txt = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        if lower_txt.contains("android:debuggable=\"true\"") {
            out.push(DocFinding {
                rule_id: "DOC-APK-DEBUG",
                severity: "suspicious",
                description: "Android manifest enables android:debuggable=\"true\"",
            });
        }
        if lower_txt.contains("android:usescleartexttraffic=\"true\"") {
            out.push(DocFinding {
                rule_id: "DOC-APK-CLEARTEXT",
                severity: "heuristic",
                description: "Android manifest permits cleartext HTTP traffic",
            });
        }
        if lower_txt.contains("android:allowbackup=\"true\"") {
            out.push(DocFinding {
                rule_id: "DOC-APK-BACKUP",
                severity: "heuristic",
                description: "Android manifest enables android:allowBackup=\"true\"",
            });
        }
    }

    out
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_weaponized_pdf_and_ignores_clean_pdf() {
        let bad =
            b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /JavaScript (app.alert(1)) /Launch (cmd) >>";
        let hits = inspect_document_bytes("invoice.pdf", bad);
        let ids: Vec<&str> = hits.iter().map(|h| h.rule_id).collect();
        assert!(ids.contains(&"DOC-PDF-JS"));
        assert!(ids.contains(&"DOC-PDF-OPENACTION"));
        assert!(ids.contains(&"DOC-PDF-LAUNCH"));

        let clean = b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >>";
        assert!(inspect_document_bytes("report.pdf", clean).is_empty());
    }

    #[test]
    fn detects_ooxml_macros_and_svg_script() {
        let docm = b"PK\x03\x04\x14\x00\x00\x00word/vbaProject.bin\x00\x00";
        let hits = inspect_document_bytes("budget.docm", docm);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "DOC-OOXML-MACRO");

        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"></svg>";
        let svg_hits = inspect_document_bytes("icon.svg", svg);
        assert_eq!(svg_hits[0].rule_id, "DOC-SVG-SCRIPT");

        let clean_svg =
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"10\" height=\"10\"/></svg>";
        assert!(inspect_document_bytes("clean.svg", clean_svg).is_empty());
    }
}
