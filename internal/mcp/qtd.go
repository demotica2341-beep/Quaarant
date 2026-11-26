package mcp

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	qtdv1 "github.com/demotica2341-beep/Quaarant/internal/api/qtd/v1"
)

func copyIn(ctx context.Context, c qtdv1.SandboxServiceClient, id, dir string, r io.Reader) error {
	st, err := c.CopyIn(ctx)
	if err != nil {
		return err
	}
	if err := st.Send(&qtdv1.CopyInRequest{Msg: &qtdv1.CopyInRequest_Header_{Header: &qtdv1.CopyInRequest_Header{SandboxId: id, Dir: dir}}}); err != nil {
		return err
	}
	buf := make([]byte, 256<<10)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if err := st.Send(&qtdv1.CopyInRequest{Msg: &qtdv1.CopyInRequest_TarChunk{TarChunk: append([]byte(nil), buf[:n]...)}}); err != nil {
				break
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	_, err = st.CloseAndRecv()
	return err
}

// copyOut streams a sandbox path as a tar.
func copyOut(ctx context.Context, c qtdv1.SandboxServiceClient, id, p string) (*tar.Reader, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	st, err := c.CopyOut(ctx, &qtdv1.CopyOutRequest{SandboxId: id, Path: p})
	if err != nil {
		cancel()
		return nil, nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		for {
			m, err := st.Recv()
			if errors.Is(err, io.EOF) {
				_ = pw.Close()
				return
			}
			if err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			if _, err := pw.Write(m.GetTarChunk()); err != nil {
				return
			}
		}
	}()
	return tar.NewReader(pr), func() { cancel(); _ = pr.Close() }, nil
}

// parseNet reads none, log or allow:a.com,b.org (qtd validates the names again).
func parseNet(s string) (*qtdv1.NetPolicy, error) {
	switch {
	case s == "" || s == "none":
		return &qtdv1.NetPolicy{Mode: qtdv1.NetPolicy_MODE_NONE}, nil
	case s == "log":
		return &qtdv1.NetPolicy{Mode: qtdv1.NetPolicy_MODE_LOG}, nil
	case strings.HasPrefix(s, "allow:"):
		var ds []string
		for _, d := range strings.Split(strings.TrimPrefix(s, "allow:"), ",") {
			if d = strings.TrimSpace(d); d != "" {
				ds = append(ds, d)
			}
		}
		if len(ds) == 0 {
			return nil, errors.New("net allow: needs at least one domain")
		}
		return &qtdv1.NetPolicy{Mode: qtdv1.NetPolicy_MODE_ALLOW, AllowDomains: ds}, nil
	}
	return nil, fmt.Errorf("net %.40q: want none, log or allow:DOMAIN[,DOMAIN...]", s)
}

var bytesRe = regexp.MustCompile(`^(\d+)([kmg]?)$`)

func parseBytes(s string) (uint64, error) {
	m := bytesRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
	if m == nil {
		return 0, fmt.Errorf("memory %.20q: want e.g. 512m or 2g", s)
	}
	n, err := strconv.ParseUint(m[1], 10, 40)
	if err != nil {
		return 0, err
	}
	return n << map[string]uint{"": 0, "k": 10, "m": 20, "g": 30}[m[2]], nil
}
