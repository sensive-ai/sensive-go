// Copyright 2026 Sensive, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build unix

package sensiveclient

import (
	"context"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestAFIFOInPlaceOfTheTokenFileIsRefusedWithoutWaiting(t *testing.T) {
	// A FIFO no one writes to: opened for reading the usual way, it blocks
	// until a writer comes, which here is never.
	path := filepath.Join(t.TempDir(), "token")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := (&fileToken{path: path}).Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("err = %v, want the FIFO refused", err)
	}
}
