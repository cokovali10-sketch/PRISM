# PRISM Mathematical & Physics Engine (`prism-math`)

All algorithms are implemented in zero-dependency Rust (`crates/prism-math/src/lib.rs`) and verified with unit tests.

## 1. Information Theory
- **Shannon Entropy**: $H(X) = -\sum_{i} p_i \log_2 p_i \in [0, 8]$ bits/byte (`shannon_entropy`).
- **Sliding-Window Entropy Heatmap**: computes local entropy across windows (`sliding_entropy`) to flag packed/encrypted sections (`H >= 7.2`).
- **KL-Divergence**: $D_{KL}(P \parallel Q) = \sum P_i \ln(P_i / Q_i)$ with Laplace smoothing (`kl_divergence`).
- **Byte Diversity Ratio**: unique bytes / 256 (`byte_diversity_ratio`).

## 2. Graph Theory
- **Tarjan SCC Cycle Detection**: exact $O(V + E)$ cycle finder (`DirectedGraph::find_cycles`).
- **PageRank**: iterative blast-radius ranking (`DirectedGraph::pagerank`).

## 3. Signal Processing & Time-Series Physics
- **Radix-2 Cooley-Tukey FFT**: frequency magnitudes for periodicity/beaconing detection (`fft_magnitudes`).
- **Z-Score Anomaly Detection**: flags $|x - \mu| / \sigma > \theta$ (`zscore_anomalies`).
- **CUSUM Change-Point Detection**: cumulative sum shift detector (`cusum_detect`).

## 4. Probability & 3D Topology
- **Bayesian Risk Fusion**: posterior probability update (`bayesian_risk`).
- **Euler Characteristic**: $\chi = V - E + F$ manifold check (`euler_characteristic`).
