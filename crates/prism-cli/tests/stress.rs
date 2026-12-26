//! Property-style fuzz & stress smoke tests (zero panics on adversarial inputs).

use prism_analyzers::analyze_file;
use prism_antivirus::parse_binary_header;
use prism_core::Category;
use prism_math::{byte_distribution, jensen_shannon_divergence, shannon_entropy, DirectedGraph};
use std::collections::HashSet;

struct Lcg(u64);

impl Lcg {
    fn next_u8(&mut self) -> u8 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        (self.0 >> 33) as u8
    }
}

#[test]
fn fuzz_binary_header_parser_never_panics() {
    let mut rng = Lcg(0xdead_beef);
    for len in 0..=256 {
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = rng.next_u8();
        }
        let _ = parse_binary_header(&buf);
    }
}

#[test]
fn property_entropy_and_jsd_stay_within_mathematical_bounds() {
    let mut rng = Lcg(0x1234_5678_9abc_def0);
    for _ in 0..50 {
        let a: Vec<u8> = (0..64).map(|_| rng.next_u8()).collect();
        let b: Vec<u8> = (0..64).map(|_| rng.next_u8()).collect();
        let h = shannon_entropy(&a);
        assert!(
            (0.0..=8.0 + 1e-9).contains(&h),
            "entropy out of range: {}",
            h
        );
        let p = byte_distribution(&a);
        let q = byte_distribution(&b);
        let js1 = jensen_shannon_divergence(&p, &q);
        let js2 = jensen_shannon_divergence(&q, &p);
        assert!((js1 - js2).abs() < 1e-9, "JSD must be symmetric");
        assert!(js1 >= -1e-9 && js1 <= 2.0f64.ln() + 1e-9);
    }
}

#[test]
fn property_pagerank_sums_to_one_on_random_graphs() {
    let mut rng = Lcg(0xcafe_babe);
    for n in [1usize, 5, 12, 20] {
        let mut g = DirectedGraph::new(n);
        for u in 0..n {
            for v in 0..n {
                if rng.next_u8().is_multiple_of(5) {
                    g.add_edge(u, v);
                }
            }
        }
        let pr = g.pagerank(0.85, 50);
        let sum: f64 = pr.iter().sum();
        assert!((sum - 1.0).abs() < 1e-5, "pagerank sum={}", sum);
    }
}

#[test]
fn stress_analyzers_handle_unicode_and_adversarial_lines() {
    let cats: HashSet<Category> = [
        Category::Secrets,
        Category::Sast,
        Category::Config,
        Category::Privacy,
        Category::Quality,
        Category::AiSafety,
    ]
    .into_iter()
    .collect();
    let payload = format!(
        "{}\n{}\n{}\n",
        "🔥".repeat(200),
        "sk-".repeat(100),
        "://@".repeat(50)
    );
    let _ = analyze_file("weird.py", &payload, &cats);
}
