package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

func executeFullCorpusRun(
	ctx context.Context,
	samples []Sample,
	opts ReplayOptions,
) ([]SampleOutcome, time.Duration, int64, error) {
	if len(samples) == 0 {
		return nil, 0, 0, errors.New("no samples selected for replay")
	}
	loader, err := newSampleLoader(samples)
	if err != nil {
		return nil, 0, 0, err
	}
	defer loader.close()
	outcomes := make([]SampleOutcome, len(samples))
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	controller := &runController{cancel: cancel}

	workerCount := min(opts.Concurrency, len(samples))
	if workerCount < 1 {
		workerCount = 1
	}
	var next atomic.Int64
	var connectionsOpened atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workerCount)
	start := time.Now()

	for i := 0; i < workerCount; i++ {
		go func() {
			defer wg.Done()
			client := &persistentClient{
				target:            opts.Target,
				timeout:           opts.Timeout,
				connectionsOpened: &connectionsOpened,
			}
			defer client.closeConn()
			for {
				if runCtx.Err() != nil {
					return
				}
				index64 := next.Add(1) - 1
				if index64 >= int64(len(samples)) {
					return
				}
				index := int(index64)
				sample := samples[index]
				raw, err := loader.read(sample)
				if err != nil {
					controller.fail(fmt.Errorf("read corpus sample %s: %w", sample.ID, err))
					return
				}
				meta := parseRequestMeta(raw)
				exclusion := ""
				if sample.Label == labelBlack {
					exclusion = effectiveExclusionWithMeta(raw, meta)
				}
				wire := normalizeConnectionKeepAlive(raw)
				halfClose := requestNeedsWriteHalfClose(raw, meta)
				reusableRequest := !halfClose && requestCanReuseConnection(raw, meta)
				status, latencyNS, kind, detail := client.replay(
					runCtx,
					wire,
					string(meta.Method),
					halfClose,
					reusableRequest,
				)
				if runCtx.Err() != nil {
					return
				}
				outcomes[index] = SampleOutcome{
					ID:            sample.ID,
					Label:         sample.Label,
					Method:        string(meta.Method),
					ExclusionCode: exclusion,
					Completed:     kind == "",
					Status:        status,
					ErrorKind:     kind,
					ErrorDetail:   detail,
					LatencyNS:     latencyNS,
				}
			}
		}()
	}

	wg.Wait()
	elapsed := time.Since(start)
	if controller.err != nil {
		return nil, 0, 0, controller.err
	}
	if ctx.Err() != nil {
		return nil, 0, 0, ctx.Err()
	}
	return outcomes, elapsed, connectionsOpened.Load(), nil
}
