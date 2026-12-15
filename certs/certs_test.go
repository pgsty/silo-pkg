// Copyright (c) 2015-2021 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package certs_test

import (
	"context"
	"crypto/tls"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/pgsty/silo-pkg/v3/certs"
)

func updateCerts(crt, key string) {
	// ignore error handling
	crtSource, _ := os.Open(crt)
	defer crtSource.Close()
	crtDest, _ := os.Create("public.crt")
	defer crtDest.Close()
	io.Copy(crtDest, crtSource)

	keySource, _ := os.Open(key)
	defer keySource.Close()
	keyDest, _ := os.Create("private.key")
	defer keyDest.Close()
	io.Copy(keyDest, keySource)
}

func TestNewManager(t *testing.T) {
	ctx, cancelFn := context.WithCancel(context.Background())
	defer cancelFn()
	c, err := certs.NewManager(ctx, "public.crt", "private.key", tls.LoadX509KeyPair)
	if err != nil {
		t.Fatal(err)
	}
	hello := &tls.ClientHelloInfo{}
	gcert, err := c.GetCertificate(hello)
	if err != nil {
		t.Fatal(err)
	}
	expectedCert, err := tls.LoadX509KeyPair("public.crt", "private.key")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gcert.Certificate, expectedCert.Certificate) {
		t.Error("certificate doesn't match expected certificate")
	}
	_, err = certs.NewManager(ctx, "public.crt", "new-private.key", tls.LoadX509KeyPair)
	if err == nil {
		t.Fatal("Expected to fail but got success")
	}

	allCerts := c.GetAllCertificates()
	var found bool
	for _, cert := range allCerts {
		if cert.Issuer.String() != "CN=minio.io,OU=Engineering,O=Minio,L=Redwood City,ST=CA,C=US" {
			t.Error("Unexpected cert issuer found")
		}
		found = true
	}
	if !found {
		t.Error("atleast one public cert is expected")
	}

	var nilMgr *certs.Manager
	if len(nilMgr.GetAllCertificates()) != 0 {
		t.Error("no public cert is expected")
	}
}

func TestValidPairAfterWrite(t *testing.T) {
	ctx, cancelFn := context.WithCancel(context.Background())
	defer cancelFn()
	expectedCert, err := tls.LoadX509KeyPair("new-public.crt", "new-private.key")
	if err != nil {
		t.Fatal(err)
	}

	c, err := certs.NewManager(ctx, "public.crt", "private.key", tls.LoadX509KeyPair)
	if err != nil {
		t.Fatal(err)
	}

	updateCerts("new-public.crt", "new-private.key")
	defer updateCerts("original-public.crt", "original-private.key")

	// Wait for the write event. On Windows, file watching uses polling
	// instead of fsnotify, so we need a longer wait.
	wait := 200 * time.Millisecond
	if runtime.GOOS == "windows" {
		wait = 2 * time.Second
	}
	time.Sleep(wait)

	hello := &tls.ClientHelloInfo{}
	gcert, err := c.GetCertificate(hello)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(gcert.Certificate, expectedCert.Certificate) {
		t.Error("certificate doesn't match expected certificate")
	}

	rInfo := &tls.CertificateRequestInfo{}
	gcert, err = c.GetClientCertificate(rInfo)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(gcert.Certificate, expectedCert.Certificate) {
		t.Error("client certificate doesn't match expected certificate")
	}
}

func TestNonMatchingCertificate(t *testing.T) {
	ctx, cancelFn := context.WithCancel(context.Background())
	defer cancelFn()
	c, err := certs.NewManager(ctx, "public.crt", "private.key", tls.LoadX509KeyPair)
	if err != nil {
		t.Fatal(err)
	}
	err = c.AddCertificate("server.crt", "server.key")
	if err != nil {
		t.Fatal(err)
	}

	hello := &tls.ClientHelloInfo{ServerName: "non-matching"}
	gcert, err := c.GetCertificate(hello)
	if err != nil {
		t.Fatal(err)
	}
	expectedCert, err := tls.LoadX509KeyPair("public.crt", "private.key")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gcert.Certificate, expectedCert.Certificate) {
		t.Error("certificate doesn't match expected certificate")
	}
	_, err = certs.NewManager(ctx, "public.crt", "new-private.key", tls.LoadX509KeyPair)
	if err == nil {
		t.Fatal("Expected to fail but got success")
	}
}

func TestManagerReloadAfterRename(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses periodic reload instead of directory events")
	}
	for _, name := range []string{"regular", "linked-directory"} {
		t.Run(name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if name == "linked-directory" {
				link := filepath.Join(t.TempDir(), "certs")
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
				dir = link
			}
			certFile, keyFile := filepath.Join(dir, "public.crt"), filepath.Join(dir, "private.key")
			install := func(src, dest string) {
				t.Helper()
				data, err := os.ReadFile(src)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(dest+".tmp", data, 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.Rename(dest+".tmp", dest); err != nil {
					t.Fatal(err)
				}
			}
			install("public.crt", certFile)
			install("private.key", keyFile)
			m, err := certs.NewManager(t.Context(), certFile, keyFile, tls.LoadX509KeyPair)
			if err != nil {
				t.Fatal(err)
			}
			// A second rotation verifies that replacement did not detach the watcher.
			for _, prefix := range []string{"new-", "original-"} {
				expected, err := tls.LoadX509KeyPair(prefix+"public.crt", prefix+"private.key")
				if err != nil {
					t.Fatal(err)
				}
				install(prefix+"public.crt", certFile)
				install(prefix+"private.key", keyFile)
				deadline := time.Now().Add(3 * time.Second)
				for {
					server, err := m.GetCertificate(&tls.ClientHelloInfo{})
					if err != nil {
						t.Fatal(err)
					}
					client, err := m.GetClientCertificate(&tls.CertificateRequestInfo{})
					if err != nil {
						t.Fatal(err)
					}
					if reflect.DeepEqual(server.Certificate, expected.Certificate) && reflect.DeepEqual(client.Certificate, expected.Certificate) {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("manager did not load %spublic.crt after replacement", prefix)
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
		})
	}
}
