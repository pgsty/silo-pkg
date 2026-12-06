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
				for _, args := range []Args{
					{Action: KMSCreateKeyAdminAction, BucketName: "team-a"},
					{Action: KMSKeyStatusAdminAction},
				} {
					decision := p.Decide(&args)
					if decision == AllowDecision || (effect == "Deny" && field == "Resource" && decision != DenyDecision) {
						t.Errorf("unsafe legacy decision %v for %v in %s", decision, args, doc)
					}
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

func TestAdminWildcardSeparatesS3AndKMSResources(t *testing.T) {
	for _, tc := range []struct {
		name               string
		statements         string
		kmsSecret, kmsTeam bool
		kmsStatus          bool
		s3Audit, s3Secret  bool
		serverInfo         bool
	}{
		{
			name:       "deny s3 bucket keeps kms allowed",
			statements: `{"Effect":"Allow","Action":"admin:*"},{"Effect":"Deny","Action":"admin:*","Resource":"arn:aws:s3:::audit-logs"}`,
			kmsSecret:  true, kmsTeam: true, kmsStatus: true,
			s3Audit: false, s3Secret: true,
			serverInfo: true,
		},
		{
			name:       "allow except s3 bucket keeps kms allowed",
			statements: `{"Effect":"Allow","Action":"admin:*","NotResource":"arn:aws:s3:::audit-logs"}`,
			kmsSecret:  true, kmsTeam: true, kmsStatus: true,
			s3Audit: false, s3Secret: true,
			serverInfo: true,
		},
		{
			name:       "allow only s3 bucket does not grant kms",
			statements: `{"Effect":"Allow","Action":"admin:*","Resource":"arn:aws:s3:::audit-logs"}`,
			kmsSecret:  false, kmsTeam: false, kmsStatus: false,
			s3Audit: true, s3Secret: false,
			serverInfo: false,
		},
		{
			name:       "deny except s3 bucket denies kms",
			statements: `{"Effect":"Allow","Action":"admin:*"},{"Effect":"Deny","Action":"admin:*","NotResource":"arn:aws:s3:::audit-logs"}`,
			kmsSecret:  false, kmsTeam: false, kmsStatus: false,
			s3Audit: true, s3Secret: false,
			serverInfo: false,
		},
		{
			name:       "deny kms key keeps s3 bucket with same name allowed",
			statements: `{"Effect":"Allow","Action":"admin:*"},{"Effect":"Deny","Action":"admin:*","Resource":"arn:minio:kms:::secret-key"}`,
			kmsSecret:  false, kmsTeam: true, kmsStatus: true,
			s3Audit: true, s3Secret: true,
			serverInfo: true,
		},
		{
			name:       "allow except kms key keeps s3 bucket with same name allowed",
			statements: `{"Effect":"Allow","Action":"admin:*","NotResource":"arn:minio:kms:::secret-key"}`,
			kmsSecret:  false, kmsTeam: true, kmsStatus: true,
			s3Audit: true, s3Secret: true,
			serverInfo: true,
		},
		{
			name:       "allow only kms key does not grant s3 bucket or server info",
			statements: `{"Effect":"Allow","Action":"admin:*","Resource":"arn:minio:kms:::secret-key"}`,
			kmsSecret:  true, kmsTeam: false, kmsStatus: true,
			s3Audit: false, s3Secret: false,
			serverInfo: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `{"Version":"2012-10-17","Statement":[` + tc.statements + `]}`
			p, err := ParseConfigStrict(strings.NewReader(doc))
			if err != nil {
				t.Fatalf("ParseConfigStrict(%s): %v", doc, err)
			}
			for _, kmsAction := range []Action{KMSCreateKeyAdminAction, KMSKeyStatusAdminAction} {
				if got := p.IsAllowed(Args{Action: kmsAction, BucketName: "secret-key"}); got != tc.kmsSecret {
					t.Errorf("%s secret-key: got %v, want %v", kmsAction, got, tc.kmsSecret)
				}
				if got := p.IsAllowed(Args{Action: kmsAction, BucketName: "team-a"}); got != tc.kmsTeam {
					t.Errorf("%s team-a: got %v, want %v", kmsAction, got, tc.kmsTeam)
				}
			}
			if got := p.IsAllowed(Args{Action: KMSKeyStatusAdminAction}); got != tc.kmsStatus {
				t.Errorf("keyless KMSKeyStatusAdminAction: got %v, want %v", got, tc.kmsStatus)
			}
			if got := p.IsAllowed(Args{Action: Action(GetBucketQuotaAdminAction), BucketName: "audit-logs"}); got != tc.s3Audit {
				t.Errorf("GetBucketQuota audit-logs: got %v, want %v", got, tc.s3Audit)
			}
			if got := p.IsAllowed(Args{Action: Action(GetBucketQuotaAdminAction), BucketName: "secret-key"}); got != tc.s3Secret {
				t.Errorf("GetBucketQuota secret-key: got %v, want %v", got, tc.s3Secret)
			}
			if got := p.IsAllowed(Args{Action: Action(ServerInfoAdminAction)}); got != tc.serverInfo {
				t.Errorf("ServerInfo: got %v, want %v", got, tc.serverInfo)
			}
		})
	}

	// Malformed legacy KMS resources on admin:* must still fail closed across both S3 and KMS.
	for _, effect := range []string{"Allow", "Deny"} {
		for _, field := range []string{"Resource", "NotResource"} {
			doc := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":%q,"Action":"admin:*",%q:"arn:minio:kms:::team/*"}]}`, effect, field)
			p, err := ParseConfig(strings.NewReader(doc))
			if err != nil {
				t.Fatal(err)
			}
			if err := p.ValidateStrict(); err == nil {
				t.Fatalf("accepted invalid KMS resource in %s", doc)
			}
			for _, args := range []Args{
				{Action: KMSKeyStatusAdminAction, BucketName: "team"},
				{Action: KMSKeyStatusAdminAction},
				{Action: Action(GetBucketQuotaAdminAction), BucketName: "team"},
			} {
				dec := p.Decide(&args)
				if dec == AllowDecision || (effect == "Deny" && field == "Resource" && dec != DenyDecision) {
					t.Fatalf("unsafe legacy decision %v for %v in %s", dec, args, doc)
				}
			}
		}
	}
}

func TestKeylessAndTwoPhaseKMSPolicy(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		statements                       string
		phase1, keyAllowed, keyForbidden bool
	}{
		{
			name:       "key-scoped deny permits list phase 1 and filters denied key",
			statements: `{"Effect":"Allow","Action":"kms:*","Resource":"arn:minio:kms:::*"},{"Effect":"Deny","Action":"kms:*","Resource":"arn:minio:kms:::forbidden-key"}`,
			phase1:     true, keyAllowed: true, keyForbidden: false,
		},
		{
			name:       "deny NotResource permits list phase 1 and keeps exempted key",
			statements: `{"Effect":"Allow","Action":"kms:*"},{"Effect":"Deny","Action":"kms:*","NotResource":"arn:minio:kms:::allowed-key"}`,
			phase1:     true, keyAllowed: true, keyForbidden: false,
		},
		{
			name:       "wildcard kms deny blocks phase 1 and all keys",
			statements: `{"Effect":"Allow","Action":"kms:*"},{"Effect":"Deny","Action":"kms:*","Resource":"arn:minio:kms:::*"}`,
			phase1:     false, keyAllowed: false, keyForbidden: false,
		},
		{
			name:       "unrestricted kms deny blocks phase 1 and all keys",
			statements: `{"Effect":"Allow","Action":"kms:*"},{"Effect":"Deny","Action":"kms:*"}`,
			phase1:     false, keyAllowed: false, keyForbidden: false,
		},
		{
			name:       "allow NotResource wildcard excludes all keys including phase 1",
			statements: `{"Effect":"Allow","Action":"kms:*","NotResource":"arn:minio:kms:::*"}`,
			phase1:     false, keyAllowed: false, keyForbidden: false,
		},
		{
			name:       "allow NotResource single key permits phase 1 and excludes single key",
			statements: `{"Effect":"Allow","Action":"kms:*","NotResource":"arn:minio:kms:::forbidden-key"}`,
			phase1:     true, keyAllowed: true, keyForbidden: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `{"Version":"2012-10-17","Statement":[` + tc.statements + `]}`
			p, err := ParseConfigStrict(strings.NewReader(doc))
			if err != nil {
				t.Fatalf("ParseConfigStrict(%s): %v", doc, err)
			}
			for _, keylessAction := range []Action{KMSListKeysAction, KMSStatusAction, KMSMetricsAction, KMSAPIAction, KMSVersionAction} {
				if got := p.IsAllowed(Args{Action: keylessAction}); got != tc.phase1 {
					t.Errorf("%s keyless: got %v, want %v", keylessAction, got, tc.phase1)
				}
			}
			if got := p.IsAllowed(Args{Action: KMSListKeysAction, BucketName: "allowed-key"}); got != tc.keyAllowed {
				t.Errorf("ListKeys allowed-key: got %v, want %v", got, tc.keyAllowed)
			}
			if got := p.IsAllowed(Args{Action: KMSListKeysAction, BucketName: "forbidden-key"}); got != tc.keyForbidden {
				t.Errorf("ListKeys forbidden-key: got %v, want %v", got, tc.keyForbidden)
			}
		})
	}
}

func TestKMSAllNonemptyKeys(t *testing.T) {
	for _, tc := range []struct {
		patterns []string
		all      bool
	}{
		{[]string{"?*"}, true}, {[]string{"*?"}, true}, {[]string{"**?**"}, true},
		{[]string{"?", "??", "*???"}, true}, {[]string{"?", "???*"}, false},
		{[]string{"?"}, false}, {[]string{"??*"}, false}, {[]string{"team-*"}, false},
	} {
		scope := NewResourceSet()
		for _, p := range tc.patterns {
			scope.Add(NewKMSResource(p))
		}
		actions := NewActionSet(KMSListKeysAction)
		for _, s := range []Statement{
			{Actions: actions, Effect: Deny, Resources: scope},
			{Actions: actions, Effect: Allow, NotResources: scope},
		} {
			if got := s.IsAllowed(Args{Action: KMSListKeysAction}); got == tc.all {
				t.Errorf("%s %v: keyless allowed=%t, want %t", s.Effect, tc.patterns, got, !tc.all)
			}
			for _, key := range []string{"a", "ab", "abc", "team-east"} {
				want := !scope.Match(key, nil)
				if got := s.IsAllowed(Args{Action: KMSListKeysAction, BucketName: key}); got != want {
					t.Errorf("%s %v: key %q allowed=%t, want %t", s.Effect, tc.patterns, key, got, want)
				}
			}
		}
	}
}

func TestKMSAdminResourceAfterActionNarrowing(t *testing.T) {
	for _, actions := range []string{`"admin:*"`, `["admin:KMSKeyStatus","admin:ServerInfo"]`, `"admin:ServerInfo"`} {
		doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":` + actions + `,"Resource":"arn:minio:kms:::team"}]}`
		p, err := ParseConfigStrict(strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		if p.IsAllowed(Args{Action: Action(ServerInfoAdminAction)}) {
			t.Errorf("KMS key scope granted ServerInfo with actions %s", actions)
		}
	}
}

func TestStoredBareKMSARNAdminDecisions(t *testing.T) {
	for _, resource := range []string{ResourceARNKMSPrefix, "*" + ResourceARNKMSPrefix} {
		for _, stmt := range []string{
			`{"Effect":"Allow","Action":"admin:*","NotResource":%q}`,
			`{"Effect":"Allow","Action":"admin:*"},{"Effect":"Deny","Action":"admin:*","Resource":%q}`,
		} {
			doc := `{"Version":"2012-10-17","Statement":[` + fmt.Sprintf(stmt, resource) + `]}`
			if _, err := ParseConfigStrict(strings.NewReader(doc)); err == nil {
				t.Fatalf("accepted new policy with %q", resource)
			}
			p, err := ParseConfig(strings.NewReader(doc))
			if err != nil {
				t.Fatal(err)
			}
			for _, args := range []Args{{Action: Action(ServerInfoAdminAction)}, {Action: Action(GetBucketQuotaAdminAction), BucketName: "team"}, {Action: KMSKeyStatusAdminAction}, {Action: KMSKeyStatusAdminAction, BucketName: "team"}} {
				if p.IsAllowed(args) {
					t.Errorf("stored bare KMS ARN granted %s on %q", args.Action, args.BucketName)
				}
			}
		}
	}
}
