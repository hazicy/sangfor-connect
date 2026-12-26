package hook

import (
	"context"
	"sync"

	"github.com/hazicy/sangfor-connect/internal/log"
)

type TerminalFunc func(ctx context.Context) error
type TerminalItem struct {
	f    TerminalFunc
	name string
}

var terminalFuncList []TerminalItem

var terminalBegin = false
var terminalMu sync.Mutex

func RegisterTerminalFunc(execName string, fun TerminalFunc) {
	terminalMu.Lock()
	defer terminalMu.Unlock()

	if terminalBegin {
		log.Debugf("Terminal already started, skip registering hook: %s", execName)
		return
	}

	terminalFuncList = append(terminalFuncList, TerminalItem{
		f:    fun,
		name: execName,
	})
	log.Debugf("Register terminal hook: %s", execName)
}

func ExecTerminalFunc(ctx context.Context) []error {
	terminalMu.Lock()
	if terminalBegin {
		terminalMu.Unlock()
		return nil
	}
	terminalBegin = true
	funcList := append([]TerminalItem(nil), terminalFuncList...)
	terminalMu.Unlock()

	var errList []error
	for i := len(funcList) - 1; i >= 0; i-- {
		item := funcList[i]
		log.Debugf("Exec terminal hook: %s", item.name)
		if err := item.f(ctx); err != nil {
			errList = append(errList, err)
			log.Warnf("Terminal hook %s failed: %v", item.name, err)
		} else {
			log.Debugf("Terminal hook %s succeeded", item.name)
		}
	}
	return errList
}

func IsTerminal() bool {
	terminalMu.Lock()
	defer terminalMu.Unlock()

	return terminalBegin
}
