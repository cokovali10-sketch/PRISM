//! Analyzer quality & accuracy evaluation metrics (`Precision`, `Recall`, `F1`, `FPR`, `FNR`).

/// Confusion matrix counts for evaluating analyzer accuracy on labeled fixtures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConfusionMatrix {
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    pub fn_: usize,
}

impl ConfusionMatrix {
    pub fn precision(&self) -> f64 {
        let den = self.tp + self.fp;
        if den == 0 {
            0.0
        } else {
            self.tp as f64 / den as f64
        }
    }

    pub fn recall(&self) -> f64 {
        let den = self.tp + self.fn_;
        if den == 0 {
            0.0
        } else {
            self.tp as f64 / den as f64
        }
    }

    pub fn f1_score(&self) -> f64 {
        let p = self.precision();
        let r = self.recall();
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }

    pub fn false_positive_rate(&self) -> f64 {
        let den = self.fp + self.tn;
        if den == 0 {
            0.0
        } else {
            self.fp as f64 / den as f64
        }
    }

    pub fn false_negative_rate(&self) -> f64 {
        let den = self.fn_ + self.tp;
        if den == 0 {
            0.0
        } else {
            self.fn_ as f64 / den as f64
        }
    }

    pub fn specificity(&self) -> f64 {
        let den = self.tn + self.fp;
        if den == 0 {
            0.0
        } else {
            self.tn as f64 / den as f64
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"tp\":{},\"fp\":{},\"tn\":{},\"fn\":{},\"precision\":{:.4},\"recall\":{:.4},\"f1\":{:.4},\"fpr\":{:.4},\"fnr\":{:.4}}}",
            self.tp,
            self.fp,
            self.tn,
            self.fn_,
            self.precision(),
            self.recall(),
            self.f1_score(),
            self.false_positive_rate(),
            self.false_negative_rate(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_precision_recall_f1_fpr_fnr() {
        let cm = ConfusionMatrix {
            tp: 8,
            fp: 2,
            tn: 18,
            fn_: 2,
        };
        assert!((cm.precision() - 0.8).abs() < 1e-9);
        assert!((cm.recall() - 0.8).abs() < 1e-9);
        assert!((cm.f1_score() - 0.8).abs() < 1e-9);
        assert!((cm.false_positive_rate() - 0.1).abs() < 1e-9);
        assert!((cm.false_negative_rate() - 0.2).abs() < 1e-9);
        assert!(cm.to_json().contains("\"f1\":0.8000"));
    }

    #[test]
    fn handles_zero_denominators_safely() {
        let empty = ConfusionMatrix::default();
        assert_eq!(empty.precision(), 0.0);
        assert_eq!(empty.recall(), 0.0);
        assert_eq!(empty.f1_score(), 0.0);
    }
}
