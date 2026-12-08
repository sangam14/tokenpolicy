//! `tp-gateway` — End-to-end policy, template, detector, capability, and telemetry pipeline.

#[cfg(feature = "http")]
pub mod http;

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;
use tp_capability::{
    CapabilityDecision, CapabilityError, CapabilityGuard, CapabilityPolicy, ToolArguments, ToolCall,
};
use tp_detector::{Detector, DetectorError, DetectorReport};
use tp_ir::SecurityTokenStream;
use tp_policy::engine::{EvaluationResult, Finding, PolicyEngine};
use tp_policy::policy::{PolicyConfig, PolicyError, Verdict};
use tp_provenance::{build_security_token_stream, TrustLevel};
use tp_telemetry::{AuditEvent, TelemetrySink, TelemetryVerdict};
use tp_template::{Role, TemplateBuilder, TemplateError};
use tp_tokenizer::{Tokenizer, TokenizerError};
use tp_unicode::Action;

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
    #[error("detector block threshold must be finite and between 0 and 1, got {0}")]
    InvalidDetectorThreshold(f64),
    #[error("request ID must contain 1 to 128 printable ASCII characters")]
    InvalidRequestId,
}

#[derive(Debug, Clone, Default)]
pub struct GatewayConfig {
    /// `None` keeps detector scores informational; set a threshold only after
    /// evaluating it against the application's own data.
    pub detector_block_threshold: Option<f64>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TrustedPromptContext<'a> {
    /// Trusted application-owned prompt content. Never deserialize this from
    /// an untrusted request.
    pub system_prompt: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayRequest {
    pub request_id: String,
    pub user_prompt: String,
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
    detector_block_threshold: Option<f64>,
}

impl<T: Tokenizer> Gateway<T> {
    pub fn new(
        policy: PolicyConfig,
        capability_policy: CapabilityPolicy,
        tokenizer: T,
        telemetry: Arc<TelemetrySink>,
    ) -> Result<Self, GatewayError> {
        Self::new_with_config(
            policy,
            capability_policy,
            tokenizer,
            telemetry,
            GatewayConfig::default(),
        )
    }

    pub fn new_with_config(
        policy: PolicyConfig,
        capability_policy: CapabilityPolicy,
        tokenizer: T,
        telemetry: Arc<TelemetrySink>,
        config: GatewayConfig,
    ) -> Result<Self, GatewayError> {
        if let Some(threshold) = config.detector_block_threshold {
            if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
                return Err(GatewayError::InvalidDetectorThreshold(threshold));
            }
        }
        Ok(Self {
            engine: PolicyEngine::new(policy, tokenizer)?,
            detector: Detector::default_detector()?,
            template: TemplateBuilder::chatml_default()?,
            capability: CapabilityGuard::new(capability_policy)?,
            telemetry,
            detector_block_threshold: config.detector_block_threshold,
        })
    }

    pub fn handle_prompt(&self, req: &GatewayRequest) -> Result<GatewayResponse, GatewayError> {
        self.handle_prompt_with_context(req, TrustedPromptContext::default())
    }

    pub fn handle_prompt_with_context(
        &self,
        req: &GatewayRequest,
        context: TrustedPromptContext<'_>,
    ) -> Result<GatewayResponse, GatewayError> {
        if req.request_id.is_empty()
            || req.request_id.len() > 128
            || !req.request_id.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(GatewayError::InvalidRequestId);
        }

        let mut policy_result = self.engine.evaluate(&req.user_prompt)?;
        let detector_report = if policy_result.verdict == Verdict::Block
            && policy_result.token_ir.tokens.is_empty()
        {
            DetectorReport::default()
        } else {
            self.detector.analyze(&req.user_prompt)
        };

        let detector_blocked = self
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
            if let Some(system_prompt) = context.system_prompt {
                segments.push((Role::System, system_prompt, Some(TrustLevel::System)));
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
                    rendered_token_ir = Some(ir);
                    if self.engine.policy().block_cross_boundary_tokens {
                        let cross_cnt = rendered_token_ir
                            .as_ref()
                            .map(|s| s.cross_boundary_tokens().len())
                            .unwrap_or(0);
                        if cross_cnt > 0 {
                            allowed = false;
                            policy_result.verdict = Verdict::Block;
                            policy_result.sanitized_text = None;
                            policy_result.findings.push(Finding {
                                stage: 3,
                                rule_id: "boundary.cross_trust".into(),
                                action: Action::Block,
                                message: format!(
                                    "Detected {cross_cnt} rendered token(s) crossing trust boundaries"
                                ),
                            });
                        } else {
                            rendered_prompt = Some(rendered.text);
                        }
                    } else {
                        rendered_prompt = Some(rendered.text);
                    }
                }
                Err(error @ TemplateError::DelimiterInjection { .. }) => {
                    allowed = false;
                    policy_result.verdict = Verdict::Block;
                    policy_result.sanitized_text = None;
                    policy_result.findings.push(Finding {
                        stage: 3,
                        rule_id: "template.delimiter".into(),
                        action: Action::Block,
                        message: error.to_string(),
                    });
                }
                Err(error) => return Err(error.into()),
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
            findings_count: policy_result.findings.len() + detector_report.matched_signatures.len(),
        });

        Ok(GatewayResponse {
            allowed,
            rendered_prompt,
            rendered_token_ir,
            policy_result,
            detector_report,
        })
    }

    pub fn authorize_tool(&self, call: &ToolCall, caller_trust: TrustLevel) -> CapabilityDecision {
        self.capability.authorize(call, caller_trust)
    }

    /// Authorize the parsed, schema-validated arguments the application will execute.
    pub fn authorize_tool_arguments(
        &self,
        tool: &str,
        arguments: &ToolArguments,
        caller_trust: TrustLevel,
    ) -> CapabilityDecision {
        self.capability
            .authorize_arguments(tool, arguments, caller_trust)
    }

    pub fn telemetry(&self) -> &TelemetrySink {
        &self.telemetry
    }
}
