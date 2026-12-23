package osint

import (
	"context"
	"fmt"
	"strings"
)

type Service struct {
	client *Client
}

func NewService(client *Client) *Service {
	if client == nil {
		client = NewClient(DefaultTimeout)
	}
	return &Service{client: client}
}

func (s *Service) Execute(ctx context.Context, module, target string) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || s.client == nil {
		return nil, fmt.Errorf("serviço OSINT não inicializado")
	}

	switch strings.ToLower(strings.TrimSpace(module)) {
	case "username":
		return s.client.Username(ctx, target)
	case "email":
		return s.client.Email(ctx, target)
	case "domain":
		return s.client.Domain(ctx, target)
	case "ip":
		return s.client.IP(ctx, target)
	case "phone":
		return s.client.Phone(ctx, target)
	case "metadata":
		return Metadata(ctx, target)
	case "search":
		return s.client.Search(ctx, target)
	default:
		return nil, fmt.Errorf("módulo desconhecido: %s", module)
	}
}
