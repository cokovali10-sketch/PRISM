//! Zero-dependency Aho-Corasick multi-pattern string matcher.
//!
//! Builds a trie with BFS failure links so any number of literal patterns can be
//! matched in a single linear pass over input text.

use std::collections::{HashMap, VecDeque};

/// A match emitted by [`AhoCorasick::find_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    pub pattern_idx: usize,
    pub start: usize,
    pub end: usize,
}

#[derive(Default)]
struct Node {
    next: HashMap<u8, usize>,
    fail: usize,
    outputs: Vec<usize>,
}

/// Linear-time multi-pattern automaton over UTF-8 bytes.
pub struct AhoCorasick {
    nodes: Vec<Node>,
    lengths: Vec<usize>,
}

impl AhoCorasick {
    /// Compile a list of non-empty literal patterns into an automaton.
    pub fn new(patterns: &[&str]) -> Self {
        let mut nodes = vec![Node::default()];
        let mut lengths = Vec::with_capacity(patterns.len());

        for (idx, pat) in patterns.iter().enumerate() {
            lengths.push(pat.len());
            if pat.is_empty() {
                continue;
            }
            let mut cur = 0usize;
            for &b in pat.as_bytes() {
                if let Some(&nxt) = nodes[cur].next.get(&b) {
                    cur = nxt;
                } else {
                    let nxt = nodes.len();
                    nodes.push(Node::default());
                    nodes[cur].next.insert(b, nxt);
                    cur = nxt;
                }
            }
            nodes[cur].outputs.push(idx);
        }

        // Build failure links via BFS.
        let mut queue = VecDeque::new();
        let root_edges: Vec<(u8, usize)> = nodes[0].next.iter().map(|(&b, &n)| (b, n)).collect();
        for (_, child) in root_edges {
            nodes[child].fail = 0;
            queue.push_back(child);
        }

        while let Some(u) = queue.pop_front() {
            let edges: Vec<(u8, usize)> = nodes[u].next.iter().map(|(&b, &n)| (b, n)).collect();
            for (b, v) in edges {
                let mut f = nodes[u].fail;
                while f != 0 && !nodes[f].next.contains_key(&b) {
                    f = nodes[f].fail;
                }
                let fail_target = nodes[f].next.get(&b).copied().unwrap_or(0);
                nodes[v].fail = if fail_target == v { 0 } else { fail_target };
                let inherited = nodes[nodes[v].fail].outputs.clone();
                nodes[v].outputs.extend(inherited);
                queue.push_back(v);
            }
        }

        Self { nodes, lengths }
    }

    /// Return all pattern occurrences (including overlapping matches) in `text`.
    pub fn find_all(&self, text: &str) -> Vec<Match> {
        let mut state = 0usize;
        let mut matches = Vec::new();
        for (i, &b) in text.as_bytes().iter().enumerate() {
            while state != 0 && !self.nodes[state].next.contains_key(&b) {
                state = self.nodes[state].fail;
            }
            if let Some(&nxt) = self.nodes[state].next.get(&b) {
                state = nxt;
            }
            for &pat_idx in &self.nodes[state].outputs {
                let len = self.lengths[pat_idx];
                matches.push(Match {
                    pattern_idx: pat_idx,
                    start: i + 1 - len,
                    end: i + 1,
                });
            }
        }
        matches
    }

    /// Fast boolean check returning `true` if any pattern occurs in `text`.
    pub fn contains_any(&self, text: &str) -> bool {
        let mut state = 0usize;
        for &b in text.as_bytes() {
            while state != 0 && !self.nodes[state].next.contains_key(&b) {
                state = self.nodes[state].fail;
            }
            if let Some(&nxt) = self.nodes[state].next.get(&b) {
                state = nxt;
            }
            if !self.nodes[state].outputs.is_empty() {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_overlapping_and_disjoint_patterns() {
        let ac = AhoCorasick::new(&["he", "she", "his", "hers"]);
        let m = ac.find_all("ushers");
        let ids: Vec<usize> = m.iter().map(|x| x.pattern_idx).collect();
        assert!(ids.contains(&1)); // "she"
        assert!(ids.contains(&0)); // "he"
        assert!(ids.contains(&3)); // "hers"
        assert!(ac.contains_any("this is fine"));
        assert!(!ac.contains_any("no match at all"));
    }

    #[test]
    fn handles_empty_patterns_safely() {
        let ac = AhoCorasick::new(&["", "token"]);
        assert_eq!(ac.find_all("api_token").len(), 1);
        assert!(!ac.contains_any("clean"));
    }
}
