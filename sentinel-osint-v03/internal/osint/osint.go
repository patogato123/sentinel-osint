package osint

import (
	"context"
	"errors"
	"strings"
	"sync"
)

// Module identifies a registered OSINT capability in the package.
type Module string

const (
	ModuleUsername Module = "username"
	ModuleEmail    Module = "email"
	ModuleDomain   Module = "domain"
	ModuleIP       Module = "ip"
	ModulePhone    Module = "phone"
	ModuleMetadata Module = "metadata"
	ModuleSearch   Module = "search"
)

// Task defines a single target execution inside a batch run.
type Task struct {
	Module Module `json:"module"`
	Target string `json:"target"`
}

// TaskOutput stores the outcome of one module in a batch run.
type TaskOutput struct {
	Module Module `json:"module"`
	Target string `json:"target"`
	Data   any    `json:"data,omitempty"`
	Error  string `json:"error,omitempty"`
}

// SupportedModules returns the canonical module order used by the TUI and reports.
func SupportedModules() []Module {
	return []Module{
		ModuleUsername,
		ModuleEmail,
		ModuleDomain,
		ModuleIP,
		ModulePhone,
		ModuleMetadata,
		ModuleSearch,
	}
}

// RunBatch executes multiple OSINT tasks with bounded concurrency and context cancellation.
func (s *Service) RunBatch(ctx context.Context, tasks []Task, concurrency int) ([]TaskOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil {
		return nil, errors.New("serviço OSINT não inicializado")
	}
	if len(tasks) == 0 {
		return nil, nil
	}
	if concurrency < 1 {
		concurrency = 2
	}

	outputs := make([]TaskOutput, len(tasks))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, t := range tasks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		wg.Add(1)
		go func(idx int, task Task) {
			defer wg.Done()

			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				outputs[idx] = TaskOutput{
					Module: task.Module,
					Target: task.Target,
					Error:  ctx.Err().Error(),
				}
				return
			}
			defer func() { <-sem }()

			res, err := s.Execute(ctx, string(task.Module), strings.TrimSpace(task.Target))
			out := TaskOutput{
				Module: task.Module,
				Target: task.Target,
				Data:   res,
			}
			if err != nil {
				out.Error = err.Error()
			}
			outputs[idx] = out
		}(i, t)
	}

	wg.Wait()
	return outputs, nil
}
