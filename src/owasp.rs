//! OWASP Top 10:2025, the reference for every finding.

pub const CATEGORIES: [(&str, &str, &str); 10] = [
    (
        "A01",
        "Broken Access Control",
        "A01_2025-Broken_Access_Control",
    ),
    (
        "A02",
        "Security Misconfiguration",
        "A02_2025-Security_Misconfiguration",
    ),
    (
        "A03",
        "Software Supply Chain Failures",
        "A03_2025-Software_Supply_Chain_Failures",
    ),
    (
        "A04",
        "Cryptographic Failures",
        "A04_2025-Cryptographic_Failures",
    ),
    ("A05", "Injection", "A05_2025-Injection"),
    ("A06", "Insecure Design", "A06_2025-Insecure_Design"),
    (
        "A07",
        "Authentication Failures",
        "A07_2025-Authentication_Failures",
    ),
    (
        "A08",
        "Software or Data Integrity Failures",
        "A08_2025-Software_or_Data_Integrity_Failures",
    ),
    (
        "A09",
        "Security Logging and Alerting Failures",
        "A09_2025-Security_Logging_and_Alerting_Failures",
    ),
    (
        "A10",
        "Mishandling of Exceptional Conditions",
        "A10_2025-Mishandling_of_Exceptional_Conditions",
    ),
];

/// The common weaknesses, by category.
const CWES: [(&str, &[u32]); 10] = [
    (
        "A01",
        &[
            22, 23, 35, 59, 200, 201, 284, 285, 352, 359, 425, 538, 540, 548, 552, 601, 639, 732,
            862, 863, 918,
        ],
    ),
    (
        "A02",
        &[16, 260, 315, 520, 526, 547, 611, 614, 756, 776, 942, 1004],
    ),
    ("A03", &[937, 1035, 1104, 1395]),
    (
        "A04",
        &[
            261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336,
            337, 338, 340, 347, 757, 759, 760, 916,
        ],
    ),
    (
        "A05",
        &[
            20, 74, 75, 77, 78, 79, 80, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113, 116, 564,
            643, 917, 1336,
        ],
    ),
    (
        "A06",
        &[
            73, 183, 256, 266, 269, 311, 312, 313, 316, 419, 434, 444, 451, 501, 522, 525, 602,
            656, 657, 799, 807, 841, 1021,
        ],
    ),
    (
        "A07",
        &[
            258, 259, 287, 288, 289, 290, 293, 294, 295, 297, 298, 300, 302, 303, 304, 305, 306,
            307, 308, 309, 346, 384, 521, 613, 620, 640, 798, 940,
        ],
    ),
    (
        "A08",
        &[345, 353, 426, 427, 494, 502, 506, 565, 784, 829, 830, 915],
    ),
    ("A09", &[117, 221, 223, 532, 778]),
    (
        "A10",
        &[
            209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 476, 478, 484,
            636, 703, 754, 755,
        ],
    ),
];

/// The category's core prevention advice, for findings no model has explained.
pub fn remediation(code: &str) -> &'static str {
    match code {
        "A01" => "Deny by default and check on the server, for every request, that this user may access this record or action.",
        "A02" => "Harden the configuration: disable debug features and unused services, set safe defaults and security headers, and keep settings the same in every environment.",
        "A03" => "Use only maintained dependencies from trusted sources, pin their versions and scan them for known vulnerabilities.",
        "A04" => "Use current, vetted cryptography: TLS in transit, authenticated encryption at rest, Argon2id, scrypt or bcrypt for passwords, and keys kept outside the code.",
        "A05" => "Keep data separate from commands: parameterized APIs, context-aware output encoding and allow-list input validation.",
        "A06" => "Define the abuse cases for this feature and enforce the business rules and limits on the server.",
        "A07" => "Use a proven authentication and session library, never hardcode credentials, and add multi-factor authentication and rate limiting.",
        "A08" => "Verify the integrity and origin of code and data before trusting them; never deserialize untrusted input into objects.",
        "A09" => "Log security events with enough context, keep secrets and unescaped input out of logs, and alert on suspicious activity.",
        "A10" => "Handle every error explicitly, fail closed, and do not show internal details to users.",
        _ => "Follow the OWASP guidance for this category.",
    }
}

/// "CWE-89", "cwe-89: SQL Injection" or "89" -> 89
pub fn cwe_number(text: &str) -> Option<u32> {
    let lower = text.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("cwe-").unwrap_or(&lower);
    rest.split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// The CWE decides when we know it; otherwise the proposed category; otherwise Insecure Design.
pub fn category(cwe: &str, proposed: &str) -> &'static str {
    let by_cwe = cwe_number(cwe).and_then(|n| {
        CWES.iter()
            .find(|(_, list)| list.contains(&n))
            .map(|(code, _)| *code)
    });
    let code = by_cwe.unwrap_or_else(|| {
        let head: String = proposed
            .trim()
            .chars()
            .take(3)
            .collect::<String>()
            .to_ascii_uppercase();
        CATEGORIES
            .iter()
            .find(|c| c.0 == head)
            .map_or("A06", |c| c.0)
    });
    code
}

/// "A05:2025 Injection"
pub fn label(code: &str) -> String {
    CATEGORIES
        .iter()
        .find(|c| c.0 == code)
        .map_or_else(String::new, |c| format!("{}:2025 {}", c.0, c.1))
}

pub fn url(code: &str) -> String {
    CATEGORIES
        .iter()
        .find(|c| c.0 == code)
        .map_or_else(String::new, |c| {
            format!("https://top10.owasp.org/2025/{}/", c.2)
        })
}
