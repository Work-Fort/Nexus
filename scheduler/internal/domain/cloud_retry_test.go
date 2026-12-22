package domain

import "testing"

// Which cloud codes get another attempt, on one node and through a cluster head alike.
func TestRetryableCloud(t *testing.T) {
	for code, want := range map[string]bool{
		CodeCloudInterrupted: true, CodeCloudCapacity: true, CodeCloudStaging: true, CodeCloudLost: true,
		CodeCloudImagePull: false, CodeCloudSecret: false, CodeCloudLimits: false,
		CodeCloudCredentials: false, CodeCloudCredentialsTTL: false, CodeCloudPoolNotBrokered: false,
		CodeStepFailed: false, CodeCancelled: false, "": false,
	} {
		if got := RetryableCloud(code); got != want {
			t.Errorf("RetryableCloud(%q) = %v, want %v", code, got, want)
		}
		if got := RetryableOnMember(code); want && !got {
			t.Errorf("RetryableOnMember(%q) = false, want the head to place it again", code)
		}
	}
	if got := CloudAttemptTask("nexus-c-j", 1); got != "nexus-c-j" {
		t.Errorf("attempt 1 = %q", got)
	}
	if got := CloudAttemptTask("nexus-c-j", 3); got != "nexus-c-j-a3" {
		t.Errorf("attempt 3 = %q", got)
	}
}
