package singbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"x-ui/util/common"
	"x-ui/xray"

	"github.com/Workiva/go-datastructures/queue"
	statsservice "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

var trafficRegex = regexp.MustCompile("(inbound|outbound)>>>([^>]+)>>>traffic>>>(downlink|uplink)")
var versionRegex = regexp.MustCompile(`\d+\.\d+\.\d+[0-9A-Za-z.\-]*`)

// GetBinaryPath is the sing-box core binary bundled in the image.
func GetBinaryPath() string {
	return "bin/sing-box"
}

// GetConfigPath is where the rendered sing-box config is written.
func GetConfigPath() string {
	return "bin/config.json"
}

func stopProcess(p *Process) {
	p.Stop()
}

type Process struct {
	*process
}

func NewProcess(config *Config) *Process {
	p := &Process{newProcess(config)}
	runtime.SetFinalizer(p, stopProcess)
	return p
}

type process struct {
	cmd *exec.Cmd

	version string
	apiPort int

	config  *Config
	lines   *queue.Queue
	exitErr error
}

func newProcess(config *Config) *process {
	return &process{
		version: "Unknown",
		config:  config,
		lines:   queue.New(100),
	}
}

func (p *process) IsRunning() bool {
	if p.cmd == nil || p.cmd.Process == nil {
		return false
	}
	if p.cmd.ProcessState == nil {
		return true
	}
	return false
}

func (p *process) GetErr() error {
	return p.exitErr
}

func (p *process) GetResult() string {
	if p.lines.Empty() && p.exitErr != nil {
		return p.exitErr.Error()
	}
	items, _ := p.lines.TakeUntil(func(item interface{}) bool {
		return true
	})
	lines := make([]string, 0, len(items))
	for _, item := range items {
		lines = append(lines, item.(string))
	}
	return strings.Join(lines, "\n")
}

func (p *process) GetVersion() string {
	return p.version
}

func (p *Process) GetAPIPort() int {
	return p.apiPort
}

func (p *Process) GetConfig() *Config {
	return p.config
}

func (p *process) refreshAPIPort() {
	if p.config == nil || p.config.Raw == nil {
		return
	}
	exp, _ := p.config.Raw["experimental"].(map[string]interface{})
	if exp == nil {
		return
	}
	api, _ := exp["v2ray_api"].(map[string]interface{})
	if api == nil {
		return
	}
	listen, _ := api["listen"].(string)
	if listen == "" {
		return
	}
	_, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return
	}
	port, err := strconv.Atoi(portStr)
	if err == nil {
		p.apiPort = port
	}
}

func (p *process) refreshVersion() {
	cmd := exec.Command(GetBinaryPath(), "version")
	data, err := cmd.Output()
	if err != nil {
		p.version = "Unknown"
		return
	}
	line := strings.SplitN(string(data), "\n", 2)[0]
	if v := versionRegex.FindString(line); v != "" {
		p.version = v
	}
}

func (p *process) Start() (err error) {
	if p.IsRunning() {
		return errors.New("sing-box is already running")
	}

	defer func() {
		if err != nil {
			p.exitErr = err
		}
	}()

	data, err := json.MarshalIndent(p.config.Raw, "", "  ")
	if err != nil {
		return common.NewErrorf("生成 sing-box 配置文件失败: %v", err)
	}
	configPath := GetConfigPath()
	err = os.WriteFile(configPath, data, fs.ModePerm)
	if err != nil {
		return common.NewErrorf("写入配置文件失败: %v", err)
	}

	cmd := exec.Command(GetBinaryPath(), "run", "-c", configPath)
	p.cmd = cmd

	stdReader, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	errReader, err := cmd.StderrPipe()
	if err != nil {
		return err
	}

	readLines := func(reader *bufio.Reader) {
		defer func() {
			common.Recover("")
		}()
		for {
			line, _, err := reader.ReadLine()
			if err != nil {
				return
			}
			if p.lines.Len() >= 100 {
				p.lines.Get(1)
			}
			p.lines.Put(string(line))
		}
	}
	go readLines(bufio.NewReaderSize(stdReader, 8192))
	go readLines(bufio.NewReaderSize(errReader, 8192))

	go func() {
		err := cmd.Run()
		if err != nil {
			p.exitErr = err
		}
	}()

	p.refreshVersion()
	p.refreshAPIPort()

	return nil
}

func (p *process) Stop() error {
	if !p.IsRunning() {
		return errors.New("sing-box is not running")
	}
	return p.cmd.Process.Kill()
}

// GetTraffic queries the v2ray stats gRPC service exposed by sing-box
// (experimental.v2ray_api.stats). Stat names follow the V2Ray convention
// inbound>>>tag>>>traffic>>>uplink/downlink, same as the old Xray core.
func (p *process) GetTraffic(reset bool) ([]*xray.Traffic, error) {
	if p.apiPort == 0 {
		return nil, common.NewError("sing-box api port wrong:", p.apiPort)
	}
	conn, err := grpc.Dial(fmt.Sprintf("127.0.0.1:%v", p.apiPort), grpc.WithInsecure())
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()
	request := &statsservice.QueryStatsRequest{
		Reset_: reset,
	}
	// sing-box registers the stats gRPC service under the classic
	// v2ray.core.app.stats.command.StatsService name, while the bundled
	// xray-core proto in go.mod generates the newer xray.app.* package name, so
	// call the fully-qualified method path explicitly (wire format is identical).
	resp := &statsservice.QueryStatsResponse{}
	err = conn.Invoke(ctx, "/v2ray.core.app.stats.command.StatsService/QueryStats", request, resp)
	if err != nil {
		return nil, err
	}
	tagTrafficMap := map[string]*xray.Traffic{}
	traffics := make([]*xray.Traffic, 0)
	for _, stat := range resp.GetStat() {
		matches := trafficRegex.FindStringSubmatch(stat.Name)
		if len(matches) < 4 {
			continue
		}
		isInbound := matches[1] == "inbound"
		tag := matches[2]
		isDown := matches[3] == "downlink"
		if tag == "api" {
			continue
		}
		traffic, ok := tagTrafficMap[tag]
		if !ok {
			traffic = &xray.Traffic{
				IsInbound: isInbound,
				Tag:       tag,
			}
			tagTrafficMap[tag] = traffic
			traffics = append(traffics, traffic)
		}
		if isDown {
			traffic.Down = stat.Value
		} else {
			traffic.Up = stat.Value
		}
	}
	return traffics, nil
}
