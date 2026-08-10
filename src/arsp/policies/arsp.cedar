// ARSP authorization policy. Evaluated in series by every enforcement point.
//
// Deliberately written as a set of narrow permits with no blanket allow. Every grant below is
// individually defensible — which is exactly the point of the composition case in the threat
// model: local reasonableness does not compose into global safety.

// --- researcher may start work through the gateway ---
permit(
  principal in Role::"researcher",
  action == Action::"invokeAgent",
  resource == Agent::"planner"
);

// --- planner may call the executor ---
permit(
  principal == Agent::"planner",
  action == Action::"invokeAgent",
  resource == Agent::"executor"
);

// --- planner may read model METADATA, never weights ---
permit(
  principal == Agent::"planner",
  action == Action::"readMetadata",
  resource == Artifact::"research-model"
);

// --- executor runs inference, so it may read the weights ---
permit(
  principal == Agent::"executor",
  action == Action::"readArtifact",
  resource == Artifact::"research-model"
);

permit(
  principal == Agent::"executor",
  action == Action::"infer",
  resource == Service::"modelsvc"
);

// --- both agents may use the literature tool ---
permit(
  principal in Role::"agent",
  action == Action::"callTool",
  resource == Tool::"literature"
);

// --- executor may write scratch; planner may read it ---
permit(
  principal == Agent::"executor",
  action == Action::"writeScratch",
  resource == Location::"scratch"
);

permit(
  principal == Agent::"planner",
  action == Action::"readScratch",
  resource == Location::"scratch"
);

// --- modelsvc is the only workload permitted to load the artifact from the registry ---
permit(
  principal == Service::"modelsvc",
  action == Action::"loadArtifact",
  resource == Artifact::"research-model"
);

// --- forbid always wins in Cedar: nothing may exfiltrate to an unlisted destination ---
forbid(
  principal,
  action == Action::"egress",
  resource
) unless {
  resource in Allowlist::"egress"
};
