package lab.gate

import rego.v1

# Shared test fixtures
good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "test-key",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "test-key",
	"predicate": {"failed": 0},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "test-key",
	"predicate": {"critical": 0, "high": 2},
}

# --- Rule 1: no build-identity ---
test_deny_no_build_identity if {
	res := allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [],
	}
	res == false
}

test_allow_with_build_identity if {
	res := allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
	res == true
}

# --- Rule 2: signatureVerified false ---
test_deny_signature_not_verified if {
	bad := object.union(good_build_identity, {"predicate": {"signatureVerified": false, "tree": "abc123"}})
	res := allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [bad, good_unit_test],
	}
	res == false
}

test_allow_signature_verified if {
	res := allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
	res == true
}

# --- Rule 3: wrong tree ---
test_deny_wrong_tree if {
	wrong_tree := object.union(good_build_identity, {"predicate": {"signatureVerified": true, "tree": "wrong"}})
	res := allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [wrong_tree, good_unit_test],
	}
	res == false
}

test_allow_correct_tree if {
	res := allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
	res == true
}

# --- Rule 4: no unit-test / failed > 0 ---
test_deny_no_unit_test if {
	res := allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
	res == false
}

test_deny_unit_test_failures if {
	failing := object.union(good_unit_test, {"predicate": {"failed": 3}})
	res := allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, failing],
	}
	res == false
}

test_allow_unit_test_pass if {
	res := allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
	res == true
}

# --- Rule 5: STAGING requires security-scan ---
test_deny_staging_no_security_scan if {
	res := allow with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
	res == false
}

test_allow_staging_with_security_scan if {
	res := allow with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
	res == true
}

test_deny_staging_critical_findings if {
	critical_scan := object.union(good_security_scan, {"predicate": {"critical": 1, "high": 0}})
	res := allow with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, critical_scan],
	}
	res == false
}

# DEV does not require security-scan
test_allow_dev_no_security_scan if {
	res := allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
	res == true
}
