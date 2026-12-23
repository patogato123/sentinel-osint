package tui

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unsafe"
	"unicode/utf8"
)

type cell struct {
	ch   rune
	fg   string
	bold bool
}

type screenBuffer struct {
	cols int
	rows int
	data []cell
}

func newScreenBuffer(cols, rows int) *screenBuffer {
	if cols < 1 {
		cols = 80
	}
	if rows < 1 {
		rows = 24
	}
	buf := &screenBuffer{
		cols: cols,
		rows: rows,
		data: make([]cell, cols*rows),
	}
	buf.clear()
	return buf
}

func (b *screenBuffer) clear() {
	for i := range b.data {
		b.data[i] = cell{ch: ' '}
	}
}

func (b *screenBuffer) set(x, y int, ch rune, fg string, bold bool) {
	if x < 0 || x >= b.cols || y < 0 || y >= b.rows {
		return
	}
	b.data[y*b.cols+x] = cell{ch: ch, fg: fg, bold: bold}
}

func (b *screenBuffer) writeText(x, y int, text, fg string, bold bool) {
	col := x
	for _, r := range text {
		if r == '\n' || r == '\r' {
			continue
		}
		if col >= b.cols {
			break
		}
		b.set(col, y, r, fg, bold)
		col++
	}
}

// diffFrame emits only changed cells using cursor addressing to avoid flicker.
func diffFrame(prev, next *screenBuffer, force bool) []byte {
	var out bytes.Buffer
	lastRow, lastCol := -1, -1
	var lastFG string
	var lastBold bool
	styleActive := false

	for y := 0; y < next.rows; y++ {
		for x := 0; x < next.cols; x++ {
			cur := next.data[y*next.cols+x]
			if !force && prev != nil && x < prev.cols && y < prev.rows {
				old := prev.data[y*prev.cols+x]
				if old == cur {
					continue
				}
			}
			if lastRow != y || lastCol != x {
				fmt.Fprintf(&out, "\x1b[%d;%dH", y+1, x+1)
			}
			if !styleActive || lastFG != cur.fg || lastBold != cur.bold {
				out.WriteString("\x1b[0m")
				if cur.bold {
					out.WriteString("\x1b[1m")
				}
				if cur.fg != "" {
					out.WriteString(cur.fg)
				}
				lastFG = cur.fg
				lastBold = cur.bold
				styleActive = true
			}
			if cur.ch == 0 {
				out.WriteByte(' ')
			} else {
				var tmp [utf8.UTFMax]byte
				n := utf8.EncodeRune(tmp[:], cur.ch)
				out.Write(tmp[:n])
			}
			lastRow = y
			lastCol = x + 1
		}
	}
	if styleActive {
		out.WriteString("\x1b[0m")
	}
	return out.Bytes()
}

func enterAltScreen(w io.Writer) {
	_, _ = io.WriteString(w, "\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")
}

func leaveAltScreen(w io.Writer) {
	_, _ = io.WriteString(w, "\x1b[?25h\x1b[?1049l")
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) && (s[i] < '@' || s[i] > '~') {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

type winsize struct{ Row, Col, X, Y uint16 }

func queryTermSize(out io.Writer) (int, int) {
	f, ok := out.(*os.File)
	if !ok {
		return 80, 24
	}
	ws := winsize{}
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TIOCGWINSZ),
		uintptr(unsafe.Pointer(&ws)),
	)
	if errno != 0 || ws.Col == 0 || ws.Row == 0 {
		return 80, 24
	}
	return int(ws.Col), int(ws.Row)
}

func enableRawMode(in io.Reader) (restore func(), isTTY bool, err error) {
	f, ok := in.(*os.File)
	if !ok {
		return func() {}, false, nil
	}
	info, err := f.Stat()
	if err != nil {
		return func() {}, false, err
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return func() {}, false, nil
	}
	var old syscall.Termios
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TCGETS),
		uintptr(unsafe.Pointer(&old)),
	)
	if errno != 0 {
		return func() {}, false, fmt.Errorf("TCGETS: %v", errno)
	}
	raw := old
	raw.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.ISIG
	raw.Iflag &^= syscall.IXON | syscall.ICRNL
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0
	_, _, errno = syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TCSETS),
		uintptr(unsafe.Pointer(&raw)),
	)
	if errno != 0 {
		return func() {}, false, fmt.Errorf("TCSETS: %v", errno)
	}
	return func() {
		_, _, _ = syscall.Syscall(
			syscall.SYS_IOCTL,
			f.Fd(),
			uintptr(syscall.TCSETS),
			uintptr(unsafe.Pointer(&old)),
		)
	}, true, nil
}

func readKey(r io.Reader) (string, error) {
	var b [1]byte
	if _, err := r.Read(b[:]); err != nil {
		return "", err
	}
	if b[0] >= '0' && b[0] <= '9' {
		return "rune:" + string(b[:]), nil
	}
	switch b[0] {
	case 3:
		return "ctrl+c", nil
	case 27:
		var seq [2]byte
		if _, err := io.ReadFull(r, seq[:]); err != nil {
			return "esc", nil
		}
		if seq[0] == '[' {
			switch seq[1] {
			case 'A':
				return "up", nil
			case 'B':
				return "down", nil
			}
		}
		return "esc", nil
	case '\r', '\n':
		return "enter", nil
	case 127, 8:
		return "backspace", nil
	}
	if b[0] >= '0' && b[0] <= '9' {
		return NumberToKey(string(b[:])), nil
	}
	if b[0] >= 32 && b[0] < 127 {
		return "rune:" + string(b[:]), nil
	}
	if b[0] >= 0x80 {
		// Read UTF-8 continuation bytes for accented runes (e.g. pt-br input).
		extra := 1
		if b[0]&0xE0 == 0xC0 {
			extra = 1
		} else if b[0]&0xF0 == 0xE0 {
			extra = 2
		} else if b[0]&0xF8 == 0xF0 {
			extra = 3
		}
		buf := append([]byte{b[0]}, make([]byte, extra)...)
		if _, err := io.ReadFull(r, buf[1:]); err != nil {
			return "", err
		}
		r, _ := utf8.DecodeRune(buf)
		if r != utf8.RuneError {
			return "rune:" + string(r), nil
		}
	}
	return "", nil
}

// Run starts the flicker-free TUI loop and restores the terminal on exit.
func Run(ctx context.Context, app *App, stdin io.Reader, stdout io.Writer) error {
	restore, isTTY, err := enableRawMode(stdin)
	if err != nil {
		return err
	}
	if isTTY {
		defer restore()
		enterAltScreen(stdout)
		defer leaveAltScreen(stdout)
	}

	winCh := make(chan os.Signal, 1)
	signal.Notify(winCh, syscall.SIGWINCH)
	defer signal.Stop(winCh)

	cols, rows := queryTermSize(stdout)
	app.forceRedraw = true
	_, _ = stdout.Write(app.Render(cols, rows))

	type keyEvent struct {
		key string
		err error
	}
	keyCh := make(chan keyEvent, 1)
	go func() {
		for {
			k, err := readKey(stdin)
			keyCh <- keyEvent{key: k, err: err}
			if err != nil || k == "ctrl+c" {
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-winCh:
			cols, rows = queryTermSize(stdout)
			app.forceRedraw = true
			_, _ = stdout.Write(app.Render(cols, rows))
		case ev := <-keyCh:
			if ev.err != nil {
				if ev.err == io.EOF {
					return nil
				}
				return ev.err
			}
			if app.HandleKey(ctx, ev.key) {
				return nil
			}
			cols, rows = queryTermSize(stdout)
			_, _ = stdout.Write(app.Render(cols, rows))
		}
	}
}
