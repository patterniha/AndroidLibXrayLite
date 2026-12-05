package libv2ray

import (
	"context"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
	"time"

	coregeodata "github.com/xtls/xray-core/common/geodata"
	corenet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

// writeGeodata writes the geodata file name to dir, of list, a geodata list as serial.ToTypedMessage marshals it,
// changed at changed.
func writeGeodata(t *testing.T, dir string, name string, list *serial.TypedMessage, changed time.Time) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, list.Value, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, changed, changed); err != nil {
		t.Fatal(err)
	}
}

// writeGeodataFiles writes geosite.dat with the one list TEST of domain, and geoip.dat with the one list TEST of
// the /24 network ip is in, both changed at changed.
func writeGeodataFiles(t *testing.T, dir string, domain string, ip [4]byte, changed time.Time) {
	t.Helper()
	writeGeodata(t, dir, "geosite.dat", serial.ToTypedMessage(&coregeodata.GeoSiteList{Entry: []*coregeodata.GeoSite{{
		Code:   "TEST",
		Domain: []*coregeodata.Domain{{Type: coregeodata.Domain_Full, Value: domain}},
	}}}), changed)
	writeGeodata(t, dir, "geoip.dat", serial.ToTypedMessage(&coregeodata.GeoIPList{Entry: []*coregeodata.GeoIP{{
		Code: "TEST",
		Cidr: []*coregeodata.CIDR{{Ip: []byte{ip[0], ip[1], ip[2], 0}, Prefix: 24}},
	}}}), changed)
}

// routeOf returns the tag of the outbound the running core of controller sends a connection to address by, or
// "" when no rule takes it.
func routeOf(controller *CoreController, address string) string {
	router := controller.coreInstance.GetFeature(routing.RouterType()).(routing.Router)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: corenet.TCPDestination(corenet.ParseAddress(address), 443),
	}})
	route, err := router.PickRoute(routingsession.AsRoutingContext(ctx))
	if err != nil {
		return ""
	}
	return route.GetOutboundTag()
}

func TestACoreStartedAfterTheGeodataFilesChangedMatchesByTheNewOnes(t *testing.T) {
	// With the garbage collector off, what the first core built of the files is still kept when the second
	// starts, as it is on a device until a collection happens to run.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	dir := t.TempDir()
	t.Setenv(coreAsset, dir)
	config := `{
		"log": {"loglevel": "none"},
		"outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "listed", "protocol": "freedom"}],
		"routing": {"rules": [
			{"domain": ["geosite:test"], "outboundTag": "listed"},
			{"ip": ["geoip:test"], "outboundTag": "listed"}
		]}
	}`
	controller := NewCoreController(quietCallbacks{})
	now := time.Now()

	writeGeodataFiles(t, dir, "old.example", [4]byte{192, 0, 2, 1}, now)
	if err := controller.StartLoop(config, 0); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"old.example", "192.0.2.1"} {
		if got := routeOf(controller, address); got != "listed" {
			t.Fatalf("%s went by %q with the first files", address, got)
		}
	}
	controller.StopLoop()

	// The app downloads new files in their place: of the same sizes, so that only their times tell.
	writeGeodataFiles(t, dir, "new.example", [4]byte{198, 51, 100, 1}, now.Add(time.Minute))
	if err := controller.StartLoop(config, 0); err != nil {
		t.Fatal(err)
	}
	defer controller.StopLoop()
	for _, address := range []string{"new.example", "198.51.100.1"} {
		if got := routeOf(controller, address); got != "listed" {
			t.Errorf("%s went by %q after the files were replaced", address, got)
		}
	}
	for _, address := range []string{"old.example", "192.0.2.1"} {
		if got := routeOf(controller, address); got == "listed" {
			t.Errorf("%s still went by the lists after the files were replaced", address)
		}
	}
}
