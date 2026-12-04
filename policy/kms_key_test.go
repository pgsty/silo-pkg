// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"fmt"
	"strings"
	"testing"
)

func TestNamedKMSKeyPolicy(t *testing.T) {
	for _, action := range []Action{KMSCreateKeyAdminAction, KMSKeyStatusAdminAction, KMSCreateKeyAction, KMSKeyStatusAction, KMSListKeysAction} {
		pattern := "kms:*"
		if strings.HasPrefix(string(action), "admin:") {
			pattern = "admin:KMS*"
		}
		t.Run(string(action), func(t *testing.T) {
			for _, tc := range []struct {
				name, effect, field, resource string
				team, other                   bool
			}{
				{"exact", "Allow", "Resource", "arn:minio:kms:::team-a", true, false},
				{"prefix", "Allow", "Resource", "arn:minio:kms:::team-*", true, false},
				{"deny-key", "Deny", "Resource", "arn:minio:kms:::team-a", false, true},
				{"allow-except", "Allow", "NotResource", "arn:minio:kms:::team-a", false, true},
				{"deny-except", "Deny", "NotResource", "arn:minio:kms:::team-a", true, false},
				{"deny-all", "Deny", "Resource", "*", false, false},
				{"allow-all", "Allow", "Resource", "arn:minio:kms:::*", true, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					stmt := fmt.Sprintf(`{"Effect":%q,"Action":%q,%q:%q}`, tc.effect, pattern, tc.field, tc.resource)
					if tc.effect == "Deny" {
						stmt += fmt.Sprintf(`,{"Effect":"Allow","Action":%q}`, action)
					}
					policy, err := ParseConfigStrict(strings.NewReader(`{"Version":"2012-10-17","Statement":[` + stmt + `]}`))
					if err != nil {
						t.Fatal(err)
					}
					for key, want := range map[string]bool{"team-a": tc.team, "other-a": tc.other} {
						if got := policy.IsAllowed(Args{Action: action, BucketName: key}); got != want {
							t.Errorf("key %q: got %v, want %v", key, got, want)
						}
					}
				})
			}
		})
	}
}

func TestKMSKeyIsAnOpaqueName(t *testing.T) {
	p, err := ParseConfigStrict(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"admin:KMSKeyStatus","Resource":"arn:minio:kms:::team-a"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"team-a/", "./team-a", "other/../team-a"} {
		if p.IsAllowed(Args{Action: KMSKeyStatusAdminAction, BucketName: key}) {
			t.Errorf("distinct key name %q matched team-a", key)
		}
	}
}

func TestLegacyKMSResourceValidation(t *testing.T) {
	for _, resource := range []string{"arn:minio:kms:::", "arn:aws:s3:::team-a", "arn:minio:kms:::team/a"} {
		for _, field := range []string{"Resource", "NotResource"} {
			for _, effect := range []string{"Allow", "Deny"} {
				doc := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":%q,"Action":"admin:KMS*","%s":%q}]}`, effect, field, resource)
				p, err := ParseConfig(strings.NewReader(doc))
				if err != nil {
					t.Fatal(err)
				}
				if err = p.ValidateStrict(); err == nil {
					t.Errorf("accepted invalid KMS resource on a new policy: %s", doc)
				}
				decision := p.Decide(&Args{Action: KMSCreateKeyAdminAction, BucketName: "team-a"})
				if decision == AllowDecision || (effect == "Deny" && decision != DenyDecision) {
					t.Errorf("unsafe legacy decision %v for %s", decision, doc)
				}
			}
		}
	}
	doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kms:CreateKey","Resource":"*","NotResource":"arn:minio:kms:::reserved"}]}`
	p, err := ParseConfig(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err = p.ValidateStrict(); err == nil {
		t.Fatal("new KMS policy accepted both Resource and NotResource")
	}
	if p.IsAllowed(Args{Action: KMSCreateKeyAction, BucketName: "reserved"}) {
		t.Fatal("legacy policy dropped its exclusion")
	}
}
