package export

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/subhajit/ebpf-runtime-guard/internal/alert"
)

// WebhookPOST sends JSON alerts to a SIEM/webhook endpoint without blocking the event loop.
type WebhookPOST struct {
	url      string
	client   *http.Client
	ch       chan alert.Alert
	done     chan struct{}
	stopOnce sync.Once
}

func NewWebhookPOST(url string, bufferSize int) (*WebhookPOST, error) {
	if url == "" {
		return nil, nil
	}
	if bufferSize <= 0 {
		bufferSize = 100
	}
	w := &WebhookPOST{
		url:    url,
		client: &http.Client{Timeout: 2 * time.Second},
		ch:     make(chan alert.Alert, bufferSize),
		done:   make(chan struct{}),
	}
	go w.worker()
	return w, nil
}

func (w *WebhookPOST) Send(a alert.Alert) {
	if w == nil {
		return
	}
	select {
	case w.ch <- a:
	default:
		log.Printf("webhook queue full, dropping alert for pid=%d rule=%s", a.PID, firstRule(a))
	}
}

func (w *WebhookPOST) Close() {
	if w == nil {
		return
	}
	w.stopOnce.Do(func() {
		close(w.done)
	})
}

func (w *WebhookPOST) worker() {
	for {
		select {
		case a := <-w.ch:
			if err := w.post(a); err != nil {
				log.Printf("webhook post failed: %v", err)
			}
		case <-w.done:
			return
		}
	}
}

func (w *WebhookPOST) post(a alert.Alert) error {
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ebpf-runtime-guard/1.0")
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	return nil
}

func firstRule(a alert.Alert) string {
	if len(a.Findings) == 0 {
		return "-"
	}
	return a.Findings[0].RuleID
}
