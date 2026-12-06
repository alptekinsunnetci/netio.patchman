package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"netio.patchman/internal/protocol"
)

// Container scanning (CapContainers, Linux): the agent lists running Docker
// and Podman containers, reads each image's os-release and package database
// from the container's root file system (/proc/<pid>/root, else the overlay
// merged directory) and reports them; the server matches the packages like
// a host's. Files are opened through os.Root, so symbolic links inside a
// container never lead to the host's files. Nothing runs inside containers
// (no exec); rpm databases are read with the host's rpm binary (--root).

// containerRuntimes are tried in this order.
var containerRuntimes = []string{"docker", "podman"}

// containerInspect is the part of "docker/podman inspect" the agent uses.
type containerInspect struct {
	ID        string `json:"Id"`
	Name      string `json:"Name"`
	Image     string `json:"Image"`     // image id (docker: sha256:..., podman: bare)
	ImageName string `json:"ImageName"` // podman: reference
	Config    struct {
		Image string `json:"Image"`
	} `json:"Config"`
	GraphDriver struct {
		Name string            `json:"Name"`
		Data map[string]string `json:"Data"`
	} `json:"GraphDriver"`
	State struct {
		Running bool `json:"Running"`
		Pid     int  `json:"Pid"`
	} `json:"State"`
}

// ContainersSupported reports whether this platform can scan containers.
func ContainersSupported() bool { return runtime.GOOS == "linux" }

// CollectContainers lists running containers and reads their images. The
// error list names runtimes that could not be queried.
func CollectContainers(ctx context.Context) ([]protocol.Container, []protocol.ContainerImage, []string) {
	var (
		containers []protocol.Container
		images     []protocol.ContainerImage
		errs       []string
	)
	seenImage := map[string]bool{}
	for _, rt := range containerRuntimes {
		if _, err := exec.LookPath(rt); err != nil {
			continue
		}
		list, err := inspectRunning(ctx, rt)
		if err != nil {
			// A runtime installed but not running is normal: no containers.
			if !errors.Is(err, errRuntimeDown) {
				errs = append(errs, rt+": "+err.Error())
			}
			continue
		}
		for _, c := range list {
			if len(containers) >= protocol.MaxContainers {
				break
			}
			imageID := c.Image
			if imageID != "" && !strings.HasPrefix(imageID, "sha256:") {
				imageID = "sha256:" + imageID
			}
			ref := c.Config.Image
			if c.ImageName != "" {
				ref = c.ImageName
			}
			containers = append(containers, protocol.Container{ID: c.ID, Name: strings.TrimPrefix(c.Name, "/"), Image: ref, ImageID: imageID, Runtime: rt})
			if seenImage[imageID] || len(images) >= protocol.MaxContainerImages {
				continue
			}
			seenImage[imageID] = true
			im := readContainerImage(ctx, c)
			im.ID = imageID
			images = append(images, im)
		}
	}
	return containers, images, errs
}

var errRuntimeDown = errors.New("container runtime not reachable")

// inspectRunning returns the running containers of one runtime.
func inspectRunning(ctx context.Context, rt string) ([]containerInspect, error) {
	out, _, err := run(ctx, time.Minute, rt, "ps", "-q", "--no-trunc")
	if err != nil {
		return nil, errRuntimeDown
	}
	ids := strings.Fields(string(out))
	if len(ids) > protocol.MaxContainers {
		ids = ids[:protocol.MaxContainers]
	}
	var list []containerInspect
	for len(ids) > 0 {
		n := min(len(ids), 50)
		out, _, err := run(ctx, 2*time.Minute, rt, append([]string{"inspect", "--type", "container"}, ids[:n]...)...)
		ids = ids[n:]
		if err != nil {
			// A container may stop between ps and inspect; inspect the rest.
			if len(out) == 0 {
				continue
			}
		}
		var part []containerInspect
		if err := json.Unmarshal(out, &part); err != nil {
			return list, err
		}
		for _, c := range part {
			if c.State.Running {
				list = append(list, c)
			}
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

// containerRoot returns the path of a container's root file system.
func containerRoot(c containerInspect) string {
	if c.State.Pid > 0 {
		p := "/proc/" + strconv.Itoa(c.State.Pid) + "/root"
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if m := c.GraphDriver.Data["MergedDir"]; strings.HasPrefix(m, "/") {
		if _, err := os.Stat(m); err == nil {
			return m
		}
	}
	return ""
}

// readContainerImage reads os-release and the package database of a
// container. Failures are reported in Error, not returned.
func readContainerImage(ctx context.Context, c containerInspect) protocol.ContainerImage {
	dir := containerRoot(c)
	if dir == "" {
		return protocol.ContainerImage{Error: "root file system not accessible"}
	}
	return readImageAt(ctx, dir)
}

// readImageAt reads an image's os-release and packages below dir.
func readImageAt(ctx context.Context, dir string) protocol.ContainerImage {
	var im protocol.ContainerImage
	root, err := os.OpenRoot(dir)
	if err != nil {
		im.Error = "root file system not accessible"
		return im
	}
	defer root.Close()
	if rel, err := rootOSRelease(root); err == nil {
		im.OSID, im.OSVersionID, im.OSVersion, im.OSName = rel["ID"], rel["VERSION_ID"], rel["VERSION"], rel["PRETTY_NAME"]
		im.Upstream = upstreamRelease(rel)
	}
	pkgs, pm, err := rootPackages(ctx, root, dir)
	im.PackageManager = pm
	switch {
	case err != nil:
		im.Error = err.Error()
	case pm == "":
		im.Error = "no package database"
	}
	if len(pkgs) > protocol.MaxContainerPackages {
		pkgs = pkgs[:protocol.MaxContainerPackages]
	}
	im.Packages = pkgs
	return im
}

// rootOSRelease reads os-release inside a container root.
func rootOSRelease(root *os.Root) (map[string]string, error) {
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		f, err := root.Open(p)
		if err != nil {
			continue
		}
		defer f.Close()
		return parseEnvFile(io.LimitReader(f, 64<<10))
	}
	return nil, os.ErrNotExist
}

// maxDBSize caps package database files read from containers.
const maxDBSize = 64 << 20

// rootPackages reads the first package database found in the root.
func rootPackages(ctx context.Context, root *os.Root, dir string) ([]protocol.Package, string, error) {
	if f, err := root.Open("var/lib/dpkg/status"); err == nil {
		defer f.Close()
		pkgs := parseDpkgStatus(io.LimitReader(f, maxDBSize))
		// Distroless images keep one status file per package in status.d.
		pkgs = append(pkgs, dpkgStatusDir(root)...)
		return pkgs, "dpkg", nil
	}
	if pkgs := dpkgStatusDir(root); len(pkgs) > 0 {
		return pkgs, "dpkg", nil
	}
	if f, err := root.Open("lib/apk/db/installed"); err == nil {
		defer f.Close()
		pkgs, err := parseApkInstalled(io.LimitReader(f, maxDBSize))
		return pkgs, "apk", err
	}
	for _, db := range []string{"var/lib/rpm", "usr/lib/sysimage/rpm"} {
		st, err := root.Stat(db)
		if err != nil || !st.IsDir() {
			continue
		}
		if _, err := exec.LookPath("rpm"); err != nil {
			return nil, "rpm", errors.New("rpm database found, but rpm is not installed on the host")
		}
		out, _, err := run(ctx, 2*time.Minute, "rpm", "--root", dir, "--dbpath", "/"+db, "-qa", "--qf",
			`%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n`)
		if err != nil {
			return nil, "rpm", errors.New("rpm database could not be read")
		}
		return parseRPM(out), "rpm", nil
	}
	return nil, "", nil
}

// dpkgStatusDir reads distroless status.d files.
func dpkgStatusDir(root *os.Root) []protocol.Package {
	d, err := root.Open("var/lib/dpkg/status.d")
	if err != nil {
		return nil
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil
	}
	sort.Strings(names)
	var pkgs []protocol.Package
	for _, n := range names {
		if strings.HasSuffix(n, ".md5sums") || strings.HasPrefix(n, ".") || len(pkgs) >= protocol.MaxContainerPackages {
			continue
		}
		f, err := root.Open(path.Join("var/lib/dpkg/status.d", n))
		if err != nil {
			continue
		}
		if st, err := f.Stat(); err == nil && st.Mode().IsRegular() {
			pkgs = append(pkgs, parseDpkgStatus(io.LimitReader(f, 1<<20))...)
		}
		f.Close()
	}
	return pkgs
}

// parseDpkgStatus parses a dpkg status file: installed packages only.
func parseDpkgStatus(r io.Reader) []protocol.Package {
	var pkgs []protocol.Package
	var cur protocol.Package
	var status, source string
	flush := func() {
		if cur.Name != "" && cur.Version != "" && (status == "" || strings.HasSuffix(status, " installed")) {
			if name, ver, ok := strings.Cut(source, " ("); ok {
				cur.SourceName, cur.SourceVersion = name, strings.TrimSuffix(ver, ")")
			} else if source != "" {
				cur.SourceName = source
			}
			if cur.SourceName == "" {
				cur.SourceName = cur.Name
			}
			if cur.SourceVersion == "" {
				cur.SourceVersion = cur.Version
			}
			pkgs = append(pkgs, cur)
		}
		cur, status, source = protocol.Package{}, "", ""
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // continuation of a multi-line field
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			cur.Name = v
		case "Version":
			cur.Version = v
		case "Architecture":
			cur.Arch = v
		case "Source":
			source = v
		case "Status":
			status = v
		}
	}
	flush()
	return pkgs
}
