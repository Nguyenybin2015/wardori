package server

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sync/atomic"
	"time"
)

const (
	maxSpool      = 1 << 30 // disk space for all uploads together
	uploadRate    = 32 << 10
	uploadTimeout = 5 * time.Minute
)

// spool stores uploads on disk until it is their turn to be processed, so that
// slow clients occupy neither memory nor a processing slot.
type spool struct {
	used  atomic.Int64
	max   int64
	grace time.Duration // how long an upload may fall behind uploadRate
}

type upload struct {
	*os.File
	sp     *spool
	size   int64
	digest []byte
}

// read receives a request body. The caller must close the upload.
func (sp *spool) read(w http.ResponseWriter, r *http.Request, limit int64) (up *upload, err error) {
	f, err := os.CreateTemp("", "wardori-upload-") // mode 0600
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		os.Remove(f.Name()) // on Unix the file lives on until closed, and a crash leaves nothing behind
	}
	up = &upload{File: f, sp: sp}
	defer func() {
		if err != nil {
			up.Close()
			up = nil
		}
	}()

	rc := http.NewResponseController(w)
	body, sum, start := http.MaxBytesReader(w, r.Body, limit), sha256.New(), time.Now()
	buf := make([]byte, 64<<10)
	for {
		// The more has arrived, the later the next piece is due.
		due := start.Add(sp.grace + time.Duration(up.size)*time.Second/uploadRate)
		if last := start.Add(uploadTimeout); due.After(last) {
			due = last
		}
		rc.SetReadDeadline(due)
		n, err := body.Read(buf)
		up.size += int64(n)
		if sp.used.Add(int64(n)) > sp.max {
			return up, errBusy
		}
		sum.Write(buf[:n])
		if _, err := f.Write(buf[:n]); err != nil {
			return up, fmt.Errorf("store upload: %w", err)
		}
		var tooBig *http.MaxBytesError
		switch {
		case err == io.EOF:
			up.digest = sum.Sum(nil)
			_, err = f.Seek(0, io.SeekStart)
			return up, err
		case errors.As(err, &tooBig):
			return up, fail(http.StatusRequestEntityTooLarge, "request body is larger than %d MB", limit>>20)
		case errors.Is(err, os.ErrDeadlineExceeded):
			return up, fail(http.StatusRequestTimeout, "the upload is too slow")
		case err != nil:
			return up, fail(http.StatusBadRequest, "could not read request body")
		}
	}
}

func (u *upload) Close() error {
	err := u.File.Close()
	os.Remove(u.Name())
	u.sp.used.Add(-u.size)
	return err
}
