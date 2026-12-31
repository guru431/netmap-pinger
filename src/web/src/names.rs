//! DNS names are database keys. Python's IDNA 2003 codec works label by label,
//! accepts unassigned code points for lookups and leaves ASCII labels alone.
use idna::punycode;
use stringprep::tables as t;
use unicode_normalization::UnicodeNormalization;

fn nameprep(label: &str) -> Option<String> {
    let mut mapped = String::new();
    for c in label.chars().filter(|&c| !t::commonly_mapped_to_nothing(c)) {
        let mut folded = t::case_fold_for_nfkc(c);
        let Some(first) = folded.next() else { continue };
        if first == c {
            // Python's B.3 fallback uses str.lower(). Keep the Unicode 16
            // tables used by Python 3.14 independent of the Rust toolchain.
            let [lower, extra] = unicode_case_mapping::to_lowercase(c);
            if lower != 0 {
                for code in [lower, extra].into_iter().filter(|&v| v != 0) {
                    mapped.extend(t::case_fold_for_nfkc(char::from_u32(code)?));
                }
                continue;
            }
        }
        mapped.push(first);
        mapped.extend(folded);
    }
    // Code points unknown to Unicode 3.2 must not acquire newer compatibility
    // decompositions. They also separate neighbouring combining sequences.
    let mut normalized = String::new();
    let mut rest = mapped.as_str();
    while let Some((i, c)) = rest
        .char_indices()
        .find(|&(_, c)| t::unassigned_code_point(c))
    {
        normalized.extend(rest[..i].nfkc());
        normalized.push(c);
        rest = &rest[i + c.len_utf8()..];
    }
    normalized.extend(rest.nfkc());
    if normalized.chars().any(|c| {
        t::non_ascii_space_character(c)
            || t::non_ascii_control_character(c)
            || t::private_use(c)
            || t::non_character_code_point(c)
            || t::inappropriate_for_plain_text(c)
            || t::inappropriate_for_canonical_representation(c)
            || t::change_display_properties_or_deprecated(c)
            || t::tagging_character(c)
    }) {
        return None;
    }
    let rtl = |c| !t::unassigned_code_point(c) && t::bidi_r_or_al(c);
    if normalized.contains(rtl)
        && (!normalized.starts_with(rtl)
            || !normalized.ends_with(rtl)
            || normalized
                .chars()
                .any(|c| !t::unassigned_code_point(c) && t::bidi_l(c)))
    {
        return None;
    }
    Some(normalized)
}

fn encode(label: &str) -> Option<String> {
    let mut label = if label.is_ascii() {
        label.to_ascii_lowercase()
    } else {
        nameprep(label)?
    };
    if !label.is_ascii() {
        if label.starts_with("xn--") {
            return None;
        }
        label = format!("xn--{}", punycode::encode_str(&label)?);
    }
    (1..=63).contains(&label.len()).then_some(label)
}

pub(super) fn ascii(name: &str) -> Option<String> {
    if name.is_ascii() {
        if !name.is_empty() && name.split('.').any(|l| l.is_empty() || l.len() > 63) {
            return None;
        }
        return Some(name.to_ascii_lowercase());
    }
    let mut result = String::new();
    let dots = ['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'];
    for label in name.split_terminator(dots) {
        if !result.is_empty() {
            result.push('.');
        }
        result.push_str(&encode(label)?);
    }
    if name.ends_with(dots) {
        result.push('.');
    }
    Some(result)
}

pub fn display_name(name: &str) -> Option<String> {
    let mut result = String::new();
    for label in name.split('.') {
        if !result.is_empty() {
            result.push('.');
        }
        if let Some(payload) = label.strip_prefix("xn--") {
            let decoded = punycode::decode_to_string(payload)?;
            if encode(&decoded)? != label {
                return None;
            }
            result.push_str(&decoded);
        } else {
            result.push_str(label);
        }
    }
    Some(result)
}
