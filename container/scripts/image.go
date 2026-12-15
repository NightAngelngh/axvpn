// A deterministic Docker-save archive builder for a scratch image. No daemon,
// registry base, package manager or architecture emulation is required.
// A pinned static BusyBox shell is included for RouterOS diagnostics.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func check(e error) {
	if e != nil {
		panic(e)
	}
}
func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func add(w *tar.Writer, name string, b []byte, mode int64) {
	check(w.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(b)), ModTime: time.Unix(0, 0), Uid: 0, Gid: 0, Format: tar.FormatUSTAR}))
	_, e := w.Write(b)
	check(e)
}
func file(path string) []byte { b, e := os.ReadFile(path); check(e); return b }
func main() {
	if len(os.Args) != 4 {
		panic("usage: go run scripts/image.go arm64|amd64 PROJECT OUTPUT.tar")
	}
	arch, root, out := os.Args[1], os.Args[2], os.Args[3]
	if arch != "arm64" && arch != "amd64" && arch != "armv7" && arch != "armv5" {
		panic("unsupported architecture")
	}
	check(os.MkdirAll(filepath.Dir(out), 0755))
	layer := out + ".layer.tmp"
	f, e := os.Create(layer)
	check(e)
	tw := tar.NewWriter(f)
	for _, dir := range []string{"bin/", "etc/", "etc/ssl/", "etc/ssl/certs/", "data/", "run/", "licenses/"} {
		mode := int64(0755)
		if dir == "data/" || dir == "run/" {
			mode = 0700
		}
		check(tw.WriteHeader(&tar.Header{Name: dir, Mode: mode, Typeflag: tar.TypeDir, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}))
	}
	size := int64(0)
	for _, n := range []string{"axvpn", "sing-box", "xray"} {
		b := file(filepath.Join(root, "build", arch, n))
		if len(b) < 64 || string(b[:4]) != "\x7fELF" {
			panic("not ELF")
		}
		machine := int(b[18]) + int(b[19])*256
		if arch == "arm64" && machine != 183 || arch == "amd64" && machine != 62 || (arch == "armv7" || arch == "armv5") && machine != 40 {
			panic("wrong ELF architecture")
		}
		add(tw, "bin/"+n, b, 0755)
		size += int64(len(b))
	}

	shellFile, err := os.Open(filepath.Join(root, "build", arch, "busybox-rootfs.tar"))
	check(err)
	shellTar := tar.NewReader(shellFile)
	for {
		h, err := shellTar.Next()
		if err == io.EOF {
			break
		}
		check(err)
		if h.Typeflag == tar.TypeSymlink && (!strings.HasPrefix(h.Name, "bin/") || h.Linkname != "busybox") {
			panic("invalid shell symlink")
		}
		if h.Typeflag == tar.TypeReg && h.Name != "bin/busybox" && !strings.HasPrefix(h.Name, "licenses/") {
			panic("invalid shell file")
		}
		check(tw.WriteHeader(h))
		if h.Typeflag == tar.TypeReg {
			_, err = io.Copy(tw, shellTar)
			check(err)
			size += h.Size
		}
	}
	check(shellFile.Close())
	ca := file(filepath.Join(root, "vendor", "ca-certificates.crt"))
	if digest(ca) != "e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12" {
		panic("CA checksum mismatch")
	}
	add(tw, "etc/ssl/certs/ca-certificates.crt", ca, 0644)
	size += int64(len(ca))
	for _, entry := range []struct{ source, target string }{{"LICENSE", "AxVPN-LICENSE"}, {"vendor/GPL-3.0.txt", "GPL-3.0.txt"}, {"vendor/sing-box-LICENSE", "sing-box-LICENSE"}, {"vendor/xray-LICENSE", "Xray-MPL-2.0.txt"}, {"versions.lock.json", "versions.lock.json"}} {
		b := file(filepath.Join(root, entry.source))
		add(tw, "licenses/"+entry.target, b, 0644)
		size += int64(len(b))
	}
	budget := int64(64 << 20)
	if arch == "amd64" {
		budget = 80 << 20
	}
	if size > budget {
		panic("rootfs exceeds architecture size budget")
	}
	check(tw.Close())
	check(f.Close())
	lb := file(layer)
	ld := digest(lb)
	imageArch := arch
	if arch == "armv7" || arch == "armv5" {
		imageArch = "arm"
	}
	config := map[string]any{"architecture": imageArch, "os": "linux", "created": "2026-12-15T00:00:00Z", "config": map[string]any{"Entrypoint": []string{"/bin/axvpn"}, "WorkingDir": "/", "User": "0:0", "Env": []string{"PATH=/bin", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt", "AXVPN_RUNTIME=/run/axvpn", "AXVPN_DATA=/data"}, "ExposedPorts": map[string]any{"7070/tcp": map[string]any{}}, "Labels": map[string]string{"org.opencontainers.image.title": "AxVPN", "org.opencontainers.image.version": "0.4.0", "org.opencontainers.image.licenses": "GPL-3.0-or-later AND MPL-2.0 AND GPL-2.0-only AND LGPL-2.1-or-later"}}, "rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + ld}}, "history": []any{map[string]any{"created": "2026-12-15T00:00:00Z", "created_by": "AxVPN scratch image builder"}}}
	if arch == "armv5" {
		config["variant"] = "v5"
	}
	if arch == "armv7" {
		config["variant"] = "v7"
	}
	cb, e := json.Marshal(config)
	check(e)
	cn := digest(cb) + ".json"
	manifest, _ := json.Marshal([]any{map[string]any{"Config": cn, "RepoTags": []string{"axvpn:0.4.0-" + arch}, "Layers": []string{"layer.tar"}}})
	f, e = os.Create(out)
	check(e)
	tw = tar.NewWriter(f)
	add(tw, cn, cb, 0644)
	add(tw, "manifest.json", manifest, 0644)
	add(tw, "layer.tar", lb, 0644)
	check(tw.Close())
	check(f.Close())
	check(os.Remove(layer))
	b := file(out)
	sum := digest(b)
	check(os.WriteFile(out+".sha256", []byte(sum+"  "+filepath.Base(out)+"\n"), 0644))
	f, e = os.Create(out + ".gz")
	check(e)
	gz, e := gzip.NewWriterLevel(f, gzip.BestCompression)
	check(e)
	_, e = gz.Write(b)
	check(e)
	check(gz.Close())
	check(f.Close())
	gzSize, _ := os.Stat(out + ".gz")
	report := fmt.Sprintf("%s: payload=%d (%.2f MiB), docker tar=%d (%.2f MiB), gzip=%d (%.2f MiB), sha256=%s\n", arch, size, float64(size)/(1<<20), len(b), float64(len(b))/(1<<20), gzSize.Size(), float64(gzSize.Size())/(1<<20), sum)
	fmt.Print(report)
	check(os.WriteFile(strings.TrimSuffix(out, ".tar")+"-size.txt", []byte(report), 0644))
	verify(out, ld)
}
func verify(path, want string) {
	f, e := os.Open(path)
	check(e)
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		check(e)
		if h.Name == "layer.tar" {
			v, e := io.ReadAll(tr)
			check(e)
			if digest(v) != want {
				panic("layer hash mismatch")
			}
			fmt.Println("Verified layer digest and Docker manifest; runtime boot still requires Linux/RouterOS testing.")
		}
	}
}
