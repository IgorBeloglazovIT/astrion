use crate::model::{Confidence, Exposure};


pub fn confidence_level(score: f32) -> Confidence {
    if !score.is_finite() || score < 0.67 {
        Confidence::Low
    } else if score < 0.90 {
        Confidence::Medium
    } else {
        Confidence::High
    }
}


pub fn calculate_risk_from_confidence(
    base: f32,
    exposure: Exposure,
    criticality: u8,
    confidence: f32,
    exploit: ExploitContext,
) -> f32 {
    calculate_risk(
        base,
        exposure,
        criticality,
        confidence_level(confidence),
        exploit,
    )
}


#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ExploitContext {

    pub in_kev: bool,

    pub epss: Option<f32>,
}





pub fn calculate_risk(
    base: f32,
    exposure: Exposure,
    criticality: u8,
    confidence: Confidence,
    exploit: ExploitContext,
) -> f32 {
    let base = if base.is_finite() {
        base.clamp(0.0, 10.0)
    } else {
        0.0
    };
    let criticality_factor = match criticality {
        1 => 0.6,
        2 => 0.8,
        3 => 1.0,
        4 => 1.2,
        5..=u8::MAX => 1.5,
        0 => 0.6,
    };
    let confidence_factor = match confidence {
        Confidence::Low => 0.6,
        Confidence::Medium => 0.8,
        Confidence::High => 1.0,
    };
    let exposure_factor = match exposure {
        Exposure::Internet => 1.0,
        Exposure::Dmz => 0.85,
        Exposure::Internal => 0.6,
        Exposure::Local => 0.4,
    };
    let exploit_factor = if exploit.in_kev {
        1.5
    } else {
        match exploit.epss.filter(|score| score.is_finite()) {
            Some(score) if score >= 0.5 => 1.35,
            Some(score) if score >= 0.1 => 1.15,
            _ => 1.0,
        }
    };

    (base * exposure_factor * criticality_factor * confidence_factor * exploit_factor)
        .clamp(0.0, 10.0)
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskBand {

    Critical,

    High,

    Medium,

    Low,

    Info,
}


pub fn risk_band(score: f32) -> RiskBand {
    if !score.is_finite() || score <= 0.0 {
        RiskBand::Info
    } else if score >= 9.0 {
        RiskBand::Critical
    } else if score >= 7.0 {
        RiskBand::High
    } else if score >= 4.0 {
        RiskBand::Medium
    } else {
        RiskBand::Low
    }
}

#[cfg(test)]
mod tests {
    use super::{
        calculate_risk, calculate_risk_from_confidence, confidence_level, risk_band,
        ExploitContext, RiskBand,
    };
    use crate::model::{Confidence, Exposure};

    #[test]
    fn risk_formula_matches_reference_example() {
        let score = calculate_risk(
            5.0,
            Exposure::Internet,
            4,
            Confidence::Medium,
            ExploitContext {
                in_kev: false,
                epss: Some(0.5),
            },
        );
        assert!((score - 6.48).abs() < 0.001);
    }

    #[test]
    fn kev_takes_precedence_over_epss() {
        let score = calculate_risk(
            8.0,
            Exposure::Internet,
            3,
            Confidence::High,
            ExploitContext {
                in_kev: true,
                epss: Some(0.9),
            },
        );
        assert_eq!(score, 10.0);
    }

    #[test]
    fn risk_is_clamped_and_nan_does_not_escape() {
        assert_eq!(
            calculate_risk(
                f32::NAN,
                Exposure::Internet,
                3,
                Confidence::High,
                ExploitContext {
                    in_kev: false,
                    epss: None,
                }
            ),
            0.0
        );
        assert_eq!(risk_band(f32::NAN), RiskBand::Info);
    }

    #[test]
    fn risk_bands_use_exact_boundaries() {
        assert_eq!(risk_band(9.0), RiskBand::Critical);
        assert_eq!(risk_band(7.0), RiskBand::High);
        assert_eq!(risk_band(4.0), RiskBand::Medium);
        assert_eq!(risk_band(0.1), RiskBand::Low);
        assert_eq!(risk_band(0.0), RiskBand::Info);
    }

    #[test]
    fn confidence_adapter_uses_documented_thresholds() {
        assert_eq!(confidence_level(0.66), Confidence::Low);
        assert_eq!(confidence_level(0.67), Confidence::Medium);
        assert_eq!(confidence_level(0.90), Confidence::High);
        assert_eq!(confidence_level(f32::NAN), Confidence::Low);
        assert_eq!(
            calculate_risk_from_confidence(
                5.0,
                Exposure::Internet,
                4,
                0.8,
                ExploitContext {
                    in_kev: false,
                    epss: Some(0.5),
                }
            ),
            calculate_risk(
                5.0,
                Exposure::Internet,
                4,
                Confidence::Medium,
                ExploitContext {
                    in_kev: false,
                    epss: Some(0.5),
                }
            )
        );
    }
}
