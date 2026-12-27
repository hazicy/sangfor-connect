package atrust

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/hazicy/sangfor-connect/client/atrust/auth"
	"github.com/hazicy/sangfor-connect/internal/log"
)

func (c *Client) sessionSID() (string, error) {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.SID, c.sessionErr
}

func (c *Client) setSessionSID(sid string, err error) {
	c.sessionMu.Lock()
	c.SID, c.sessionErr = sid, err
	if err == nil {
		c.lastSessionCheck = time.Now().Unix()
	} else {
		c.lastSessionCheck = -1
	}
	c.sessionMu.Unlock()
}

func (c *Client) startSessionRefresh(refresh func(context.Context) (auth.LoginResult, error), data auth.ClientAuthData, save func([]byte) error, interval time.Duration) {
	c.refreshDone = make(chan struct{})
	go func() {
		defer close(c.refreshDone)
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-c.lifecycleCtx.Done():
				return
			case <-timer.C:
			}
			snapshot, err := refresh(c.lifecycleCtx)
			if c.lifecycleCtx.Err() != nil {
				return
			}
			if errors.Is(err, auth.ErrSessionInvalid) {
				c.invalidateSession(err)
				return
			}
			if err != nil {
				log.Warnf("aTrust authConfig refresh failed: %v", err)
				timer.Reset(min(interval, time.Minute))
				continue
			}
			oldSID, _ := c.sessionSID()
			c.setSessionSID(snapshot.SID, nil)
			log.Printf("aTrust session refreshed (SID changed: %t)", oldSID != snapshot.SID)
			data.Cookies = snapshot.Cookies
			if save != nil {
				encoded, err := json.Marshal(data)
				if err == nil {
					err = save(encoded)
				}
				if err != nil {
					log.Warnf("Failed to save refreshed aTrust cookies: %v", err)
				}
			}
			timer.Reset(interval)
		}
	}()
}

func invalidSessionError(code int64, message string) error {
	return fmt.Errorf("%w (code %d): %s", auth.ErrSessionInvalid, code, message)
}
func (c *Client) invalidateSession(err error) {
	c.setSessionSID("", err)
	if c.onFailure != nil {
		c.onFailure(err)
	}
}

func (c *Client) LastSessionCheck() int64 {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.lastSessionCheck
}
