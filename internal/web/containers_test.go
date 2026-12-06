package web_test

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"netio.patchman/internal/protocol"
	"netio.patchman/internal/timeutil"
)

func TestContainerScanning(t *testing.T) {
	e, admin, _ := fleetEnv(t)
	ctx := context.Background()
	info := protocol.HostInfo{Hostname: "docker-01", MachineID: "ct1", OSID: "ubuntu", OSVersionID: "24.04", OSVersion: "24.04.1 LTS (Noble Numbat)",
		OSName: "Ubuntu 24.04.1 LTS", Arch: "amd64", PackageManager: "apt", AgentVersion: "1.2.0", Capabilities: []string{protocol.CapContainers}}
	client, id := e.agentFor(info)
	hostURL := "/servers/" + strconv.FormatInt(id, 10)
	const imgDebian = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const imgAlpine = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	openssl := protocol.Package{Name: "libssl3", Version: "3.0.11-1~deb12u2", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.11-1~deb12u2"}
	rep := protocol.Report{Host: info, CollectedAt: timeutil.Now(),
		Containers: []protocol.Container{
			{ID: strings.Repeat("a", 64), Name: "web", Image: "nginx:1.27", ImageID: imgDebian, Runtime: "docker"},
			{ID: strings.Repeat("b", 64), Name: "web-2", Image: "nginx:1.27", ImageID: imgDebian, Runtime: "docker"},
			{ID: strings.Repeat("c", 64), Name: "cache", Image: "redis:7-alpine", ImageID: imgAlpine, Runtime: "podman"},
			{ID: "not-an-id", Name: "bad", ImageID: imgAlpine, Runtime: "docker"},
		},
		ContainerImages: []protocol.ContainerImage{
			{ID: imgDebian, OSID: "debian", OSVersionID: "12", OSName: "Debian GNU/Linux 12 (bookworm)", PackageManager: "dpkg", Packages: []protocol.Package{openssl}},
			{ID: imgAlpine, OSID: "alpine", OSVersionID: "3.20.3", PackageManager: "apk", Error: "no package database"},
			{ID: "sha256:3333333333333333333333333333333333333333333333333333333333333333", OSID: "debian", OSVersionID: "12"}, // no container: dropped
		},
	}
	if err := client.Report(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if err := e.scan.ScanHost(ctx, id); err != nil {
		t.Fatal(err)
	}
	imgs, err := e.st.HostContainers(ctx, id)
	if err != nil || len(imgs) != 2 {
		t.Fatalf("images: %+v %v", imgs, err)
	}
	if imgs[0].ID != imgDebian || len(imgs[0].Containers) != 2 || imgs[0].Total() == 0 || imgs[0].Ecosystem != "Debian:12" {
		t.Errorf("debian image: %+v", imgs[0])
	}
	if imgs[1].Error != "no package database" || imgs[1].Total() != 0 || len(imgs[1].Containers) != 1 {
		t.Errorf("alpine image: %+v", imgs[1])
	}
	// Container findings stay out of the host's own findings.
	var hostFindings int
	if err := e.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE host_id = ?`, id).Scan(&hostFindings); err != nil || hostFindings != 0 {
		t.Errorf("host findings = %d %v", hostFindings, err)
	}

	status, body, _ := e.do(admin, "GET", hostURL+"?tab=containers", nil)
	expect(t, "containers tab", status, 200, body, "Konteynerler", "web, web-2", "nginx:1.27", "redis:7-alpine", "Debian:12 ile eşleştirildi", "no package database", `<td class="mono">openssl</td>`)
	status, body, _ = e.do(admin, "GET", hostURL, nil)
	expect(t, "host page tab", status, 200, body, `?tab=containers">Konteynerler <span class="tab__count">3</span>`)

	key := e.createAPIKey(admin, "ct", false)
	status, body = e.apiDo(key, "GET", "/api/v1/hosts/"+strconv.FormatInt(id, 10)+"/containers", "")
	var res struct {
		Images []struct {
			ID         string
			Containers []struct{ Name string }
			Findings   []struct {
				CVEID string `json:"cve_id"`
			}
		}
	}
	if status != 200 || json.Unmarshal([]byte(body), &res) != nil || len(res.Images) != 2 || len(res.Images[0].Findings) == 0 {
		t.Fatalf("api: %d %s", status, body)
	}

	// The next report without the alpine container removes it and its image.
	rep.Containers, rep.ContainerImages = rep.Containers[:2], rep.ContainerImages[:1]
	if err := client.Report(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if imgs, _ = e.st.HostContainers(ctx, id); len(imgs) != 1 || len(imgs[0].Containers) != 2 {
		t.Errorf("after second report: %+v", imgs)
	}
	// No containers at all.
	rep.Containers, rep.ContainerImages = nil, nil
	if err := client.Report(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if imgs, _ = e.st.HostContainers(ctx, id); len(imgs) != 0 {
		t.Errorf("after empty report: %+v", imgs)
	}
	var left int
	if err := e.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM container_findings WHERE host_id = ?`, id).Scan(&left); err != nil || left != 0 {
		t.Errorf("container findings left: %d %v", left, err)
	}
}
