// ldbdump: dump every record (including shadowed and deleted ones) from every .ldb table
// and .log journal file in a LevelDB directory, without opening the database.
// Output: one tab-separated line per record: file, seq, type(1=put,0=del), keyhex, valuehex.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/syndtr/goleveldb/leveldb/journal"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/storage"
	"github.com/syndtr/goleveldb/leveldb/table"
)

func main() {
	dir := os.Args[1]
	w := bufio.NewWriterSize(os.Stdout, 1<<20)
	defer w.Flush()
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		p := filepath.Join(dir, n)
		switch {
		case strings.HasSuffix(n, ".ldb") || strings.HasSuffix(n, ".sst"):
			f, err := os.Open(p)
			if err != nil {
				fmt.Fprintln(os.Stderr, n, err)
				continue
			}
			st, _ := f.Stat()
			r, err := table.NewReader(f, st.Size(), storage.FileDesc{Type: storage.TypeTable, Num: 1}, nil, nil, &opt.Options{})
			if err != nil {
				fmt.Fprintln(os.Stderr, n, err)
				continue
			}
			it := r.NewIterator(nil, nil)
			for it.Next() {
				k := it.Key()
				if len(k) < 8 {
					continue
				}
				t := binary.LittleEndian.Uint64(k[len(k)-8:])
				fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\n", n, t>>8, t&0xff, hex.EncodeToString(k[:len(k)-8]), hex.EncodeToString(it.Value()))
			}
			if err := it.Error(); err != nil {
				fmt.Fprintln(os.Stderr, n, "iter:", err)
			}
			it.Release()
			f.Close()
		case strings.HasSuffix(n, ".log"):
			f, err := os.Open(p)
			if err != nil {
				continue
			}
			jr := journal.NewReader(f, nil, false, true)
			for {
				rd, err := jr.Next()
				if err != nil {
					break
				}
				b, err := io.ReadAll(rd)
				if err != nil || len(b) < 12 {
					continue
				}
				seq := binary.LittleEndian.Uint64(b[:8])
				b = b[12:]
				for len(b) > 0 {
					t := b[0]
					b = b[1:]
					kl, n1 := binary.Uvarint(b)
					if n1 <= 0 || uint64(len(b)-n1) < kl {
						break
					}
					k := b[n1 : n1+int(kl)]
					b = b[n1+int(kl):]
					var v []byte
					if t == 1 {
						vl, n2 := binary.Uvarint(b)
						if n2 <= 0 || uint64(len(b)-n2) < vl {
							break
						}
						v = b[n2 : n2+int(vl)]
						b = b[n2+int(vl):]
					}
					fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\n", n, seq, t, hex.EncodeToString(k), hex.EncodeToString(v))
					seq++
				}
			}
			f.Close()
		}
	}
}
