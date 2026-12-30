// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/valyala/fasthttp"
	fr "hanzo.ai/ci/factoryrelease"
	"hanzo.ai/orm"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
	"zap-proto.io/zip"
)

const factoryExchangeLimit = 64 << 10

// WithFactoryExchange runs the private listener only alongside the normal
// IAM service. The caller owns the store until this returns. Neither a route
// nor an arbitrary handler is exported for public registration.
func WithFactoryExchange(ctx context.Context, db orm.DB, cfg *FactoryExchangeConfig, serve func(context.Context) error) error {
	if serve == nil || ctx.Err() != nil {
		return errFactoryExchange
	}
	if cfg == nil {
		return serve(ctx)
	}
	bind := cfg.Bind
	ip := bind.Addr()
	if !bind.IsValid() || bind.Port() == 0 || ip.Zone() != "" || ip.Is4In6() ||
		(!ip.IsPrivate() && !ip.IsLoopback()) || !validFactoryTLS(cfg.TLS) {
		return errFactoryExchange
	}
	ex, err := newFactoryExchange(ctx, db, *cfg)
	if err != nil {
		return err
	}
	call, err := ex.callHandler()
	if err != nil {
		return err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", bind.String())
	if err != nil {
		return err
	}

	// Close admission immediately on shutdown. Admitted calls keep the
	// bounded ServePeer deadline to finish their one-time write before
	// the shared DB closes. A private listener failure also stops IAM.
	live, stop := context.WithCancel(ctx)
	defer stop()
	drain := func() { _ = ln.Close() }
	unwatch := context.AfterFunc(ctx, drain)
	defer unwatch()
	done := make(chan error, 1)
	secure := cfg.TLS.Clone()
	go func() {
		err := fr.ServePeer(context.WithoutCancel(ctx), ln, secure, fr.IAMSAN, call)
		if live.Err() != nil && errors.Is(err, net.ErrClosed) {
			err = nil
		}
		done <- err
		stop()
	}()
	err = serve(live)
	stop()
	drain()
	return errors.Join(err, <-done)
}

func validFactoryTLS(cfg *tls.Config) bool {
	if _, err := fr.ServerTLS(cfg, fr.IAMSAN); err != nil || len(cfg.ClientCAs.Subjects()) == 0 {
		return false
	}
	pair := cfg.Certificates[0]
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
		return false
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	pub, isMLDSA := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || !isMLDSA {
		return false
	}
	value := reflect.ValueOf(signer)
	return !(value.Kind() == reflect.Pointer && value.IsNil()) && pub.Equal(signer.Public())
}

type factoryPeerKey struct{}

func (ex *factoryExchange) callHandler() (fr.PeerCall, error) {
	a := zip.New(zip.Config{AppName: "iam", BodyLimit: factoryExchangeLimit, DisableStartupMessage: true, MCP: zip.MCPConfig{Disabled: true}})
	a.Use(zip.Handler(func(fc *zip.Ctx) error {
		call, ok := fc.Fiber().RequestCtx().UserValue(factoryPeerKey{}).(context.Context)
		if !ok || call.Err() != nil {
			return fc.Fiber().SendStatus(http.StatusForbidden)
		}
		fc.SetContext(call)
		return fc.Next()
	}))
	a.Post("/iam/factory/workload/exchange", func(ctx context.Context, in *fr.ExchangeRequest) (*fr.ExchangeResponse, error) {
		peer, _ := ctx.Value(factoryPeerKey{}).(string)
		return ex.exchange(ctx, peer, in)
	}, zip.WithOperationID(fr.ExchangeScope))
	if err := a.Build(); err != nil {
		return nil, err
	}
	serve := a.Fiber().Handler()
	return func(ctx context.Context, st *tls.ConnectionState, method uint32, frame []byte, stream transport.Stream) {
		const methodHTTP = 1
		var req fasthttp.Request
		if method != methodHTTP || ctx.Err() != nil || st == nil || len(st.VerifiedChains) == 0 ||
			len(st.PeerCertificates) == 0 || len(st.PeerCertificates[0].DNSNames) != 1 ||
			zaphttp.UnmarshalRequest(frame, &req) != nil || !validExchangeEnvelope(&req) {
			return
		}
		// ServePeer verifies the sole leaf SAN. Only this connection can
		// supply peer identity. Forward no caller-controlled headers.
		peer := st.PeerCertificates[0].DNSNames[0]
		if peer != fr.GitSAN && peer != fr.CloudSAN {
			return
		}
		var clean fasthttp.Request
		clean.Header.SetMethod(http.MethodPost)
		clean.Header.SetContentType(zip.CallContentType)
		clean.Header.SetHost(fr.IAMAuthority)
		clean.SetRequestURI(factoryExchangePath)
		clean.SetBodyRaw(req.Body())
		var fc fasthttp.RequestCtx
		fc.Init(&clean, nil, nil)
		fc.SetUserValue(factoryPeerKey{}, context.WithValue(ctx, factoryPeerKey{}, peer))
		defer fc.ResetUserValues()
		serve(&fc)
		if fc.Response.StatusCode() != http.StatusOK || string(fc.Response.Header.ContentType()) != zip.CallContentType ||
			len(fc.Response.Body()) > factoryExchangeLimit || ctx.Err() != nil {
			return
		}
		if reply, err := zaphttp.MarshalResponse(&fc.Response); err == nil {
			_ = stream.Send(reply)
		}
	}, nil
}

func validExchangeEnvelope(r *fasthttp.Request) bool {
	if !r.Header.IsPost() || string(r.Header.Host()) != fr.IAMAuthority ||
		string(r.Header.RequestURI()) != factoryExchangePath || string(r.Header.ContentType()) != zip.CallContentType ||
		len(r.Body()) == 0 || len(r.Body()) > factoryExchangeLimit {
		return false
	}
	valid := true
	r.Header.VisitAll(func(k, v []byte) {
		switch strings.ToLower(string(k)) {
		case "host", "content-type", "content-length", "user-agent":
		default:
			valid = false
		}
	})
	return valid
}
