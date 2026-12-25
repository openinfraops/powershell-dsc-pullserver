package service

import (
	"reflect"
	"testing"
)

func TestSecretKeyCommandExtras_Empty(t *testing.T) {
	args, env := secretKeyCommandExtras(ConfigurationRepoConfig{})
	if len(args) != 0 {
		t.Fatalf("expected no extra args, got %v", args)
	}
	if len(env) != 0 {
		t.Fatalf("expected no extra env vars, got %v", env)
	}
}

func TestSecretKeyCommandExtras_PublicKeyOnly(t *testing.T) {
	args, env := secretKeyCommandExtras(ConfigurationRepoConfig{SecretCertificateFile: "dsc-secret.cer"})
	wantArg := []string{"-PublicKeyPath", "dsc-secret.cer"}
	if !reflect.DeepEqual(args, wantArg) {
		t.Fatalf("expected args %v, got %v", wantArg, args)
	}
	if len(env) != 0 {
		t.Fatalf("expected no env vars, got %v", env)
	}
}

func TestSecretKeyCommandExtras_ThumbprintOnly(t *testing.T) {
	args, env := secretKeyCommandExtras(ConfigurationRepoConfig{SecretCertificateThumbprint: "AABBCCDD"})
	if len(args) != 0 {
		t.Fatalf("expected no extra args, got %v", args)
	}
	wantEnv := []string{"DSC_SECRET_CERT_THUMBPRINT=AABBCCDD"}
	if !reflect.DeepEqual(env, wantEnv) {
		t.Fatalf("expected env %v, got %v", wantEnv, env)
	}
}

func TestSecretKeyCommandExtras_Both(t *testing.T) {
	args, env := secretKeyCommandExtras(ConfigurationRepoConfig{
		SecretCertificateFile:       "dsc-secret.cer",
		SecretCertificateThumbprint: "11223344",
	})
	wantArg := []string{"-PublicKeyPath", "dsc-secret.cer"}
	if !reflect.DeepEqual(args, wantArg) {
		t.Fatalf("expected args %v, got %v", wantArg, args)
	}
	wantEnv := []string{"DSC_SECRET_CERT_THUMBPRINT=11223344"}
	if !reflect.DeepEqual(env, wantEnv) {
		t.Fatalf("expected env %v, got %v", wantEnv, env)
	}
}
