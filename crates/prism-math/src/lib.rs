//! Real mathematical & physics-inspired engines for PRISM.
//!
//! Includes:
//! - Information theory: Shannon entropy, sliding-window entropy heatmap, KL-divergence.
//! - Graph theory: Tarjan SCC cycle detection, PageRank blast-radius ranking.
//! - Signal processing: Radix-2 Cooley-Tukey FFT, Z-score anomalies, CUSUM change-point detection.
//! - Probability: Bayesian risk fusion.
//! - Topology: Euler characteristic for 3D manifold checks.

use std::f64::consts::PI;

// ============================================================================
// 1. INFORMATION THEORY
// ============================================================================

/// Compute Shannon entropy $H(X) = -\sum p_i \log_2 p_i$ in bits per byte ($[0, 8]$).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Sliding-window entropy heatmap `(byte_offset, entropy_bits)`.
/// High peaks (`>= 7.2`) often indicate encrypted/compressed/packed sections or dense secrets.
pub fn sliding_entropy(bytes: &[u8], window: usize, step: usize) -> Vec<(usize, f64)> {
    if bytes.is_empty() || window == 0 || step == 0 {
        return Vec::new();
    }
    if bytes.len() <= window {
        return vec![(0, shannon_entropy(bytes))];
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + window <= bytes.len() {
        out.push((pos, shannon_entropy(&bytes[pos..pos + window])));
        pos += step;
    }
    out
}

/// Byte frequency probability distribution with Laplace smoothing ($\epsilon = 10^{-12}$).
pub fn byte_distribution(bytes: &[u8]) -> [f64; 256] {
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let total = bytes.len() as f64 + 256.0 * 1e-12;
    let mut dist = [0.0f64; 256];
    for i in 0..256 {
        dist[i] = (counts[i] as f64 + 1e-12) / total;
    }
    dist
}

/// Kullback-Leibler divergence $D_{KL}(P \parallel Q) = \sum P_i \ln(P_i / Q_i)$.
pub fn kl_divergence(p: &[f64], q: &[f64]) -> f64 {
    p.iter()
        .zip(q.iter())
        .filter(|(&pi, &qi)| pi > 0.0 && qi > 0.0)
        .map(|(&pi, &qi)| pi * (pi / qi).ln())
        .sum()
}

/// Symmetric Jensen-Shannon divergence $D_{JS}(P \parallel Q) \in [0, \ln 2]$.
pub fn jensen_shannon_divergence(p: &[f64], q: &[f64]) -> f64 {
    let m: Vec<f64> = p
        .iter()
        .zip(q.iter())
        .map(|(&pi, &qi)| 0.5 * (pi + qi))
        .collect();
    0.5 * kl_divergence(p, &m) + 0.5 * kl_divergence(q, &m)
}

/// Robust Tukey IQR outlier detector returning indices outside `[Q1 - k*IQR, Q3 + k*IQR]`.
pub fn iqr_outliers(series: &[f64], k: f64) -> Vec<usize> {
    if series.len() < 4 {
        return Vec::new();
    }
    let mut sorted = series.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = sorted.len();
    let q1 = sorted[n / 4];
    let q3 = sorted[(3 * n) / 4];
    let iqr = q3 - q1;
    let lo = q1 - k * iqr;
    let hi = q3 + k * iqr;
    series
        .iter()
        .enumerate()
        .filter_map(|(i, &x)| if x < lo || x > hi { Some(i) } else { None })
        .collect()
}

/// Lightweight uniqueness ratio (unique bytes / 256) as a fast complexity proxy.
pub fn byte_diversity_ratio(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut seen = [false; 256];
    let mut unique = 0usize;
    for &b in bytes {
        if !seen[b as usize] {
            seen[b as usize] = true;
            unique += 1;
        }
    }
    unique as f64 / 256.0
}

// ============================================================================
// 2. GRAPH THEORY (TARJAN SCC & PAGERANK)
// ============================================================================

/// Directed graph over nodes `0..num_nodes` for dependency & attack-path analysis.
#[derive(Debug, Clone)]
pub struct DirectedGraph {
    pub adj: Vec<Vec<usize>>,
}

impl DirectedGraph {
    pub fn new(num_nodes: usize) -> Self {
        Self {
            adj: vec![Vec::new(); num_nodes],
        }
    }

    pub fn add_edge(&mut self, from: usize, to: usize) {
        if from < self.adj.len() && to < self.adj.len() {
            self.adj[from].push(to);
        }
    }

    /// Find all strongly connected components representing dependency cycles (size > 1 or self-loop).
    pub fn find_cycles(&self) -> Vec<Vec<usize>> {
        let n = self.adj.len();
        let mut index = 0usize;
        let mut indices = vec![None; n];
        let mut lowlink = vec![0usize; n];
        let mut on_stack = vec![false; n];
        let mut stack = Vec::new();
        let mut cycles = Vec::new();

        for v in 0..n {
            if indices[v].is_none() {
                self.tarjan_dfs(
                    v,
                    &mut index,
                    &mut indices,
                    &mut lowlink,
                    &mut on_stack,
                    &mut stack,
                    &mut cycles,
                );
            }
        }
        cycles
    }

    #[allow(clippy::too_many_arguments)]
    fn tarjan_dfs(
        &self,
        v: usize,
        index: &mut usize,
        indices: &mut [Option<usize>],
        lowlink: &mut [usize],
        on_stack: &mut [bool],
        stack: &mut Vec<usize>,
        cycles: &mut Vec<Vec<usize>>,
    ) {
        indices[v] = Some(*index);
        lowlink[v] = *index;
        *index += 1;
        stack.push(v);
        on_stack[v] = true;

        for &w in &self.adj[v] {
            if indices[w].is_none() {
                self.tarjan_dfs(w, index, indices, lowlink, on_stack, stack, cycles);
                lowlink[v] = lowlink[v].min(lowlink[w]);
            } else if on_stack[w] {
                if let Some(iw) = indices[w] {
                    lowlink[v] = lowlink[v].min(iw);
                }
            }
        }

        if Some(lowlink[v]) == indices[v] {
            let mut scc = Vec::new();
            while let Some(w) = stack.pop() {
                on_stack[w] = false;
                scc.push(w);
                if w == v {
                    break;
                }
            }
            let self_loop = scc.len() == 1 && self.adj[v].contains(&v);
            if scc.len() > 1 || self_loop {
                scc.sort_unstable();
                cycles.push(scc);
            }
        }
    }

    /// Compute PageRank scores to estimate architectural blast radius of each node.
    pub fn pagerank(&self, damping: f64, iterations: usize) -> Vec<f64> {
        let n = self.adj.len();
        if n == 0 {
            return Vec::new();
        }
        let mut rank = vec![1.0 / n as f64; n];
        let base = (1.0 - damping) / n as f64;

        for _ in 0..iterations {
            let mut next = vec![base; n];
            let mut dangling_sum = 0.0;
            for (u, neighbors) in self.adj.iter().enumerate() {
                if neighbors.is_empty() {
                    dangling_sum += rank[u];
                } else {
                    let share = damping * rank[u] / neighbors.len() as f64;
                    for &v in neighbors {
                        next[v] += share;
                    }
                }
            }
            let dangling_share = damping * dangling_sum / n as f64;
            for r in &mut next {
                *r += dangling_share;
            }
            rank = next;
        }
        rank
    }
}

// ============================================================================
// 3. SIGNAL PROCESSING & TIME-SERIES ANOMALY DETECTION
// ============================================================================

/// Complex number for radix-2 Cooley-Tukey FFT.
#[derive(Debug, Clone, Copy)]
struct Cpx {
    re: f64,
    im: f64,
}

/// Compute single-sided FFT frequency magnitudes for a time series (zero-padded to next power of 2).
pub fn fft_magnitudes(signal: &[f64]) -> Vec<f64> {
    if signal.is_empty() {
        return Vec::new();
    }
    let n = signal.len().next_power_of_two();
    let mut buf: Vec<Cpx> = signal
        .iter()
        .map(|&v| Cpx { re: v, im: 0.0 })
        .chain(std::iter::repeat_n(
            Cpx { re: 0.0, im: 0.0 },
            n - signal.len(),
        ))
        .collect();
    fft_in_place(&mut buf);
    buf.iter()
        .take(n / 2 + 1)
        .map(|c| (c.re * c.re + c.im * c.im).sqrt())
        .collect()
}

fn fft_in_place(a: &mut [Cpx]) {
    let n = a.len();
    if n <= 1 {
        return;
    }
    let mut evens: Vec<Cpx> = a.iter().step_by(2).copied().collect();
    let mut odds: Vec<Cpx> = a.iter().skip(1).step_by(2).copied().collect();
    fft_in_place(&mut evens);
    fft_in_place(&mut odds);
    for k in 0..n / 2 {
        let angle = -2.0 * PI * k as f64 / n as f64;
        let tw = Cpx {
            re: angle.cos(),
            im: angle.sin(),
        };
        let t = Cpx {
            re: tw.re * odds[k].re - tw.im * odds[k].im,
            im: tw.re * odds[k].im + tw.im * odds[k].re,
        };
        a[k] = Cpx {
            re: evens[k].re + t.re,
            im: evens[k].im + t.im,
        };
        a[k + n / 2] = Cpx {
            re: evens[k].re - t.re,
            im: evens[k].im - t.im,
        };
    }
}

/// Detect indices where `|x - mean| / std_dev > threshold`.
pub fn zscore_anomalies(series: &[f64], threshold: f64) -> Vec<usize> {
    if series.len() < 2 {
        return Vec::new();
    }
    let n = series.len() as f64;
    let mean = series.iter().sum::<f64>() / n;
    let var = series.iter().map(|&x| (x - mean) * (x - mean)).sum::<f64>() / n;
    let std_dev = var.sqrt();
    if std_dev == 0.0 {
        return Vec::new();
    }
    series
        .iter()
        .enumerate()
        .filter_map(|(i, &x)| {
            if ((x - mean).abs() / std_dev) > threshold {
                Some(i)
            } else {
                None
            }
        })
        .collect()
}

/// Upper CUSUM change-point detector returning indices where cumulative shift exceeds `threshold`.
pub fn cusum_detect(series: &[f64], target_mean: f64, drift: f64, threshold: f64) -> Vec<usize> {
    let mut pos = 0.0;
    let mut hits = Vec::new();
    for (i, &x) in series.iter().enumerate() {
        pos = (pos + x - target_mean - drift).max(0.0);
        if pos > threshold {
            hits.push(i);
            pos = 0.0;
        }
    }
    hits
}

// ============================================================================
// 4. PROBABILITY & 3D TOPOLOGY
// ============================================================================

/// Bayesian posterior risk probability given `prior`, `likelihood_true`, and `likelihood_false`.
pub fn bayesian_risk(prior: f64, likelihood_true: f64, likelihood_false: f64) -> f64 {
    let p = prior.clamp(0.0, 1.0);
    let num = likelihood_true * p;
    let den = num + likelihood_false * (1.0 - p);
    if den == 0.0 {
        0.0
    } else {
        (num / den).clamp(0.0, 1.0)
    }
}

/// Euler characteristic $\chi = V - E + F$. For a closed genus-0 manifold, $\chi = 2$.
pub fn euler_characteristic(vertices: usize, edges: usize, faces: usize) -> isize {
    vertices as isize - edges as isize + faces as isize
}

/// Chi-squared goodness-of-fit statistic against a uniform 256-byte distribution.
///
/// Lower values (~200–320) indicate near-uniform/encrypted data; very large values indicate
/// structured text or repetitive binary padding.
pub fn chi_squared_uniform(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let expected = data.len() as f64 / 256.0;
    counts
        .iter()
        .map(|&c| {
            let diff = c as f64 - expected;
            (diff * diff) / expected
        })
        .sum()
}

/// Exact Levenshtein edit distance between two UTF-8 strings (case-sensitive).
pub fn levenshtein(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    if av.is_empty() {
        return bv.len();
    }
    if bv.is_empty() {
        return av.len();
    }
    let mut prev: Vec<usize> = (0..=bv.len()).collect();
    let mut curr = vec![0usize; bv.len() + 1];
    for (i, &ac) in av.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in bv.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bv.len()]
}

/// Jaccard similarity between two sorted, deduplicated hash sets (returns `[0.0, 1.0]`).
pub fn jaccard_similarity(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let (mut i, mut j, mut inter, mut uni) = (0usize, 0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                uni += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => {
                uni += 1;
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                uni += 1;
                j += 1;
            }
        }
    }
    uni += (a.len() - i) + (b.len() - j);
    if uni == 0 {
        0.0
    } else {
        inter as f64 / uni as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_and_kl_behave_accurately() {
        assert!((shannon_entropy(b"aaaaaaaa") - 0.0).abs() < 1e-9);
        assert!((shannon_entropy(b"ab") - 1.0).abs() < 1e-9);
        let p = byte_distribution(b"hello world");
        assert!(kl_divergence(&p, &p).abs() < 1e-9);
        let heat = sliding_entropy(b"aaaabbbbccccddddeeee", 8, 4);
        assert!(!heat.is_empty());
    }

    #[test]
    fn tarjan_finds_cycles_and_pagerank_sums_to_one() {
        let mut g = DirectedGraph::new(4);
        g.add_edge(0, 1);
        g.add_edge(1, 2);
        g.add_edge(2, 0);
        g.add_edge(2, 3);
        let cycles = g.find_cycles();
        assert_eq!(cycles, vec![vec![0, 1, 2]]);
        let pr = g.pagerank(0.85, 40);
        let sum: f64 = pr.iter().sum();
        assert!((sum - 1.0).abs() < 1e-6);
    }

    #[test]
    fn fft_zscore_cusum_bayes_and_euler() {
        let sig: Vec<f64> = (0..16)
            .map(|i| (2.0 * PI * 4.0 * i as f64 / 16.0).sin())
            .collect();
        let mag = fft_magnitudes(&sig);
        assert!(mag[4] > mag[1] * 10.0);

        let anom = zscore_anomalies(&[10.0, 10.0, 10.0, 10.0, 50.0], 1.8);
        assert_eq!(anom, vec![4]);

        let cp = cusum_detect(&[0.0, 0.0, 5.0, 5.0, 5.0], 0.0, 0.5, 6.0);
        assert!(!cp.is_empty());

        let post = bayesian_risk(0.2, 0.9, 0.1);
        assert!(post > 0.65 && post < 0.75);

        // Cube: 8 vertices, 12 edges, 6 faces -> chi = 2.
        assert_eq!(euler_characteristic(8, 12, 6), 2);

        let p = byte_distribution(b"aaaaabbbbb");
        let q = byte_distribution(b"cccccddddd");
        assert!(jensen_shannon_divergence(&p, &p).abs() < 1e-9);
        let jsd = jensen_shannon_divergence(&p, &q);
        assert!(jsd > 0.0 && jsd <= 2.0f64.ln() + 1e-9);

        let out = iqr_outliers(&[10.0, 11.0, 10.5, 11.2, 10.8, 10.1, 10.9, 99.0], 1.5);
        assert_eq!(out, vec![7]);
    }

    #[test]
    fn chi_squared_levenshtein_and_jaccard_work() {
        let uniform: Vec<u8> = (0u8..=255).cycle().take(2560).collect();
        assert!(chi_squared_uniform(&uniform) < 1e-6);
        assert!(chi_squared_uniform(b"AAAAAAAAAAAAAAAA").abs() > 100.0);

        assert_eq!(levenshtein("requests", "reqeusts"), 2);
        assert_eq!(levenshtein("lodash", "lodas"), 1);
        assert_eq!(levenshtein("tokio", "tokio"), 0);

        assert!((jaccard_similarity(&[1, 2, 3], &[2, 3, 4]) - 0.5).abs() < 1e-9);
    }
}
