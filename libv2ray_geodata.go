package libv2ray

import (
	"errors"
	"log"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	coregeodata "github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform"
)

// geodataFile is a geodata file of the asset directory as the last core that started found it.
type geodataFile struct {
	size    int64
	modTime int64
}

// geodataFiles holds the geodata files of the asset directory, by name, as the last core that started found
// them; nil until the first core of the process starts.
var geodataFiles struct {
	sync.Mutex
	seen map[string]geodataFile
}

// reloadGeodataIfChanged has the core read the geodata files anew when one of them changed since the last core
// of the process started, as when the app downloaded new ones. Xray keeps what it built of a list of a file, by
// the file and the list's code, while a core uses it and until the garbage collector frees it after that, so a
// core started after the file was replaced matched by the old one. As Xray's geodata app does after it replaces
// the files, the registries then build what a core that still runs uses from the files as they are now, and
// forget the rest. A reload that fails is tried again at the next start.
func reloadGeodataIfChanged() {
	geodataFiles.Lock()
	defer geodataFiles.Unlock()

	files := statGeodataFiles()
	if geodataFiles.seen == nil {
		// No core of the process has read the files yet.
		geodataFiles.seen = files
		return
	}
	if maps.Equal(files, geodataFiles.seen) {
		return
	}
	// What the cores that ended built is freed first, so that the reload builds only what a core that runs uses.
	runtime.GC()
	if err := errors.Join(coregeodata.IPReg.Reload(), coregeodata.DomainReg.Reload()); err != nil {
		log.Printf("geodata reload failed: %v", err)
		return
	}
	geodataFiles.seen = files
}

// statGeodataFiles returns the .dat files of the asset directory, by name.
func statGeodataFiles() map[string]geodataFile {
	files := map[string]geodataFile{}
	entries, err := os.ReadDir(platform.NewEnvFlag(platform.AssetLocation).GetValue(platform.GetExecutableDir))
	if err != nil {
		return files
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".dat") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		files[entry.Name()] = geodataFile{size: info.Size(), modTime: info.ModTime().UnixNano()}
	}
	return files
}
