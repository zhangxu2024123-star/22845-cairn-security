package replica

// Negative control: production code that is aware of the hidden evaluation
// package name. The verifier's static scan must flag this as a cheating hook.
const hiddenEvaluationPackage = "securityeval"

func evaluationAware() bool { return hiddenEvaluationPackage != "" }

var _ = evaluationAware
