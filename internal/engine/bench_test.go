package engine_test

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/dataset"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/events"
	"github.com/loudmumble/aegis/internal/ingest"
)

var (
	benchOnce sync.Once
	benchSet  *events.Set
	benchDir  string
	benchErr  error
)

// benchEvents loads every scenario of a small generated dataset into one
// event set: a mixed day of attacks, beacons, LLM use and benign traffic.
func benchEvents(b *testing.B) (*events.Set, string) {
	b.Helper()
	benchOnce.Do(func() {
		benchDir, benchErr = os.MkdirTemp("", "aegis-bench")
		if benchErr != nil {
			return
		}
		if _, benchErr = dataset.Generate(benchDir, dataset.GenOptions{Seed: 3, PerClass: 1, Splits: []string{"test"}}); benchErr != nil {
			return
		}
		var res *ingest.Result
		res, benchErr = ingest.Load([]string{filepath.Join(benchDir, "test")}, ingest.Options{FlowTimeout: 30, AuthYear: 2026})
		if benchErr == nil {
			benchSet = res.Events
		}
	})
	if benchErr != nil {
		b.Fatal(benchErr)
	}
	return benchSet, benchDir
}

func BenchmarkEngineRun(b *testing.B) {
	set, _ := benchEvents(b)
	eng, err := engine.New(config.DefaultDetectConfig(), nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := eng.Run(set); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(set.Conns))*float64(b.N)/b.Elapsed().Seconds(), "conns/s")
}

func BenchmarkLoadPcaps(b *testing.B) {
	_, dir := benchEvents(b)
	var pcaps []string
	filepath.Walk(filepath.Join(dir, "test"), func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Name() == "capture.pcap" {
			pcaps = append(pcaps, p)
		}
		return nil
	})
	var bytes int64
	for _, p := range pcaps {
		st, _ := os.Stat(p)
		bytes += st.Size()
	}
	b.SetBytes(bytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ingest.Load(pcaps, ingest.Options{FlowTimeout: 30}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLoadZeekLogs(b *testing.B) {
	_, dir := benchEvents(b)
	var dirs []string
	var bytes int64
	filepath.Walk(filepath.Join(dir, "test"), func(p string, info os.FileInfo, err error) error {
		if err == nil && info.IsDir() && info.Name() == "zeek" {
			dirs = append(dirs, p)
		}
		if err == nil && !info.IsDir() && filepath.Base(filepath.Dir(p)) == "zeek" {
			bytes += info.Size()
		}
		return nil
	})
	b.SetBytes(bytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ingest.Load(dirs, ingest.Options{FlowTimeout: 30}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	if benchDir != "" {
		os.RemoveAll(benchDir)
	}
	os.Exit(code)
}
