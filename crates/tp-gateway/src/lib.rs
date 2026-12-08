//! `tp-gateway` — End-to-end policy, template, detector, capability, and telemetry pipeline.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;
use tp_capability::{CapabilityDecision, CapabilityError, CapabilityGuard, CapabilityPolicy, ToolCall};
use tp_detector::{Detector, DetectorError, DetectorReport};
use tp_ir::SecurityTokenStream;
use tp_policy::engine::{EvaluationResult, PolicyEngine};
use tp_policy::policy::{PolicyConfig, PolicyError, Verdict};
use tp_provenance::{build_security_token_stream, TrustLevel};
use tp_telemetry::{AuditEvent, TelemetrySink, TelemetryVerdict};
use tp_template::{Role, TemplateBuilder, TemplateError};
use tp_tokenizer::{Tokenizer, TokenizerError};

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),
    #[error("tokenizer error: {0}")]
    Tokenizer(#[from] TokenizerError),
    #[error("detector error: {0}")]
    Detector(#[from] DetectorError),
    #[error("template error: {0}")]
    Template(#[from] TemplateError),
    #[error("capability error: {0}")]
    Capability(#[from] CapabilityError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayRequest {
    pub request_id: String,
    pub system_prompt: Option<String>,
    pub user_prompt: String,
    pub detector_block_threshold: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayResponse {
    pub allowed: bool,
    pub rendered_prompt: Option<String>,
    pub rendered_token_ir: Option<SecurityTokenStream>,
    pub policy_result: EvaluationResult,
    pub detector_report: DetectorReport,
}

pub struct Gateway<T: Tokenizer> {
    engine: PolicyEngine<T>,
    detector: Detector,
    template: TemplateBuilder,
    capability: CapabilityGuard,
    telemetry: Arc<TelemetrySink>,
}

impl<T: Tokenizer> Gateway<T> {
    pub fn new(
        policy: PolicyConfig,
        capability_policy: CapabilityPolicy,
        tokenizer: T,
        telemetry: Arc<TelemetrySink>,
    ) -> Result<Self, GatewayError> {
        Ok(Self {
            engine: PolicyEngine::new(policy, tokenizer)?,
            detector: Detector::default_detector()?,
            template: TemplateBuilder::chatml_default()?,
            capability: CapabilityGuard::new(capability_policy)?,
            telemetry,
        })
    }

    pub fn handle_prompt(&self, req: &GatewayRequest) -> Result<GatewayResponse, GatewayError> {
        let policy_result = self.engine.evaluate(&req.user_prompt)?;
        let detector_report = self.detector.analyze(&req.user_prompt);

        let detector_blocked = req
            .detector_block_threshold
            .map(|t| detector_report.overall_score >= t)
            .unwrap_or(false);

        let mut allowed = policy_result.verdict != Verdict::Block && !detector_blocked;
        let effective_user = policy_result
            .sanitized_text
            .as_deref()
            .unwrap_or(&req.user_prompt);

        let mut rendered_token_ir = None;
        let mut rendered_prompt = None;
        if allowed {
            let mut segments = Vec::new();
            if let Some(ref sys) = req.system_prompt {
                segments.push((Role::System, sys.as_str(), Some(TrustLevel::System)));
            }
            segments.push((Role::User, effective_user, Some(TrustLevel::User)));
            match self.template.render(&segments) {
                Ok(rendered) => {
                    let ir = build_security_token_stream(
                        self.engine.tokenizer(),
                        &rendered.text,
                        true,
                        Some(&rendered.provenance),
                        &[],
                    )?;
                    if self.engine.policy().block_cross_boundary_tokens
                        && !ir.cross_boundary_tokens().is_empty()
                    {
                        allowed = false;
                    } else {
                        rendered_prompt = Some(rendered.text);
                        rendered_token_ir = Some(ir);
                    }
                }
                Err(_) => {
                    allowed = false;
                }
            }
        }

        let tv = if !allowed {
            TelemetryVerdict::Block
        } else {
            match policy_result.verdict {
                Verdict::Allow => TelemetryVerdict::Allow,
                Verdict::Warn => TelemetryVerdict::Warn,
                Verdict::Sanitize => TelemetryVerdict::Sanitize,
                Verdict::Block => TelemetryVerdict::Block,
            }
        };

        self.telemetry.record(AuditEvent {
            request_id: req.request_id.clone(),
            verdict: tv,
            token_count: policy_result.token_count,
            detector_score: detector_report.overall_score,
            findings_count: policy_result.findings.len()
                + detector_report.matched_signatures.len(),
        });

        Ok(GatewayResponse {
            allowed,
            rendered_prompt,
            rendered_token_ir,
            policy_result,
            detector_report,
        })
    }

    pub fn authorize_tool(&self, call: &ToolCall) -> CapabilityDecision {
        self.capability.authorize(call)
    }

    pub fn telemetry(&self) -> &TelemetrySink {
        &self.telemetry
    }
}
