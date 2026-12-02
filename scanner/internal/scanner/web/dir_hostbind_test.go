package web

import (
	"reflect"
	"sync"
	"testing"

	"github.com/TokEat/argus/scanner/lib/ddfinger"
	"github.com/TokEat/argus/scanner/structs"
	"github.com/projectdiscovery/httpx/runner"
)

func TestDirBruteCallbackRecordsDirFallback(t *testing.T) {
	urlMap := map[string]structs.URLEntity{
		"http://example.com": {
			IP:       "1.1.1.1",
			Port:     80,
			WebPaths: map[string]structs.UrlPathEntity{"/": {}},
		},
	}
	lock := &sync.Mutex{}
	dirFallback := make(map[string][]string)
	rt := NewRuntime(
		urlMap,
		lock,
		nil,
		nil,
		nil,
		map[string][]string{"/admin": {"TestProduct"}},
		nil,
		map[string]structs.WorkFlowEntity{
			"TestProduct": {DirFallback: true},
		},
		dirFallback,
		&sync.Mutex{},
		nil,
	)

	rt.DirBruteCallback(runner.Result{
		URL:         "http://example.com/admin",
		Scheme:      "http",
		Host:        "example.com",
		Port:        "80",
		Path:        "/admin",
		StatusCode:  200,
		ContentType: "text/html",
		Hashes: map[string]interface{}{
			"body_md5":   "body-admin",
			"header_md5": "header-admin",
		},
	})

	want := []string{"TestProduct"}
	if !reflect.DeepEqual(dirFallback["http://example.com"], want) {
		t.Fatalf("unexpected dir fallback results: want=%v got=%v", want, dirFallback["http://example.com"])
	}

	entry := urlMap["http://example.com"]
	if _, ok := entry.WebPaths["/admin"]; !ok {
		t.Fatalf("expected dir fallback path to be recorded")
	}
}

func TestDirBruteCallbackDoesNotMarkGeneric403AsProducts(t *testing.T) {
	urlMap := map[string]structs.URLEntity{
		"http://58.210.164.90:8556": {
			IP:       "58.210.164.90",
			Port:     8556,
			WebPaths: map[string]structs.UrlPathEntity{"/": {}},
		},
	}
	var emitted []structs.OutputMessage
	rt := NewRuntime(
		urlMap,
		&sync.Mutex{},
		nil, nil, nil,
		map[string][]string{
			"/seeyon/":           {"致远互联-OA"},
			"/wui/index.html":    {"泛微-协同办公OA"},
			"/general/login.php": {"TDXK-通达OA"},
		},
		[]structs.FingerPEntity{
			{ProductName: "致远互联-OA", AllString: `path="/seeyon/"`, Rule: ddfinger.ParseRule(`path="/seeyon/"`)},
			{ProductName: "泛微-协同办公OA", AllString: `path="/wui/index.html"`, Rule: ddfinger.ParseRule(`path="/wui/index.html"`)},
			{ProductName: "TDXK-通达OA", AllString: `path="/general/login.php"`, Rule: ddfinger.ParseRule(`path="/general/login.php"`)},
			{ProductName: "TDXK-通达OA", AllString: `body="/general/login.php"`, Rule: ddfinger.ParseRule(`body="/general/login.php"`)},
		},
		nil,
		map[string][]string{},
		&sync.Mutex{},
		func(msg structs.OutputMessage) { emitted = append(emitted, msg) },
	)

	denied := runner.Result{
		Scheme:      "http",
		Host:        "58.210.164.90",
		Port:        "8556",
		StatusCode:  403,
		Title:       "403 Forbidden",
		ContentType: "text/html",
		Hashes:      map[string]interface{}{"body_md5": "same-waf", "header_md5": "same-hdr"},
	}
	for _, path := range []string{"/seeyon/", "/wui/index.html", "/general/login.php"} {
		item := denied
		item.Path = path
		item.URL = "http://58.210.164.90:8556" + path
		item.Body = `<html>403 Forbidden</html> URL: ` + item.URL
		rt.DirBruteCallback(item)
	}

	if len(emitted) != 0 {
		t.Fatalf("generic 403 directory probes should not emit active fingerprints, got %#v", emitted)
	}
}

func TestDirBruteCallbackKeepsDistinctiveContentOnProbedPath(t *testing.T) {
	urlMap := map[string]structs.URLEntity{
		"http://example.com": {
			IP:       "1.1.1.1",
			Port:     80,
			WebPaths: map[string]structs.UrlPathEntity{"/": {}},
		},
	}
	var emitted []structs.OutputMessage
	rt := NewRuntime(
		urlMap,
		&sync.Mutex{},
		nil, nil, nil,
		map[string][]string{"/seeyon/": {"致远互联-OA"}},
		[]structs.FingerPEntity{{
			ProductName: "致远互联-OA",
			AllString:   `body="seeyonProductId"`,
			Rule:        ddfinger.ParseRule(`body="seeyonProductId"`),
		}},
		nil,
		map[string][]string{},
		&sync.Mutex{},
		func(msg structs.OutputMessage) { emitted = append(emitted, msg) },
	)

	rt.DirBruteCallback(runner.Result{
		URL:         "http://example.com/seeyon/",
		Scheme:      "http",
		Host:        "example.com",
		Port:        "80",
		Path:        "/seeyon/",
		StatusCode:  200,
		Body:        `var seeyonProductId = "A8"`,
		Title:       "致远A8",
		ContentType: "text/html",
		Hashes:      map[string]interface{}{"body_md5": "seeyon-ok", "header_md5": "hdr"},
	})

	if len(emitted) != 1 || len(emitted[0].Finger) != 1 || emitted[0].Finger[0] != "致远互联-OA" {
		t.Fatalf("expected distinctive directory probe match, got %#v", emitted)
	}
}

func TestMatchingDirPathsRequiresExactRequestURI(t *testing.T) {
	rt := &Runtime{DirDB: map[string][]string{
		"/login":               {"Login"},
		"/admin/login":         {"Admin"},
		"/search?source=argus": {"Search"},
	}}

	if got := rt.matchingDirPaths("/admin/login"); !reflect.DeepEqual(got, []string{"/admin/login"}) {
		t.Fatalf("overlapping path match = %v, want exact path only", got)
	}
	if got := rt.matchingDirPaths("/search?source=argus"); !reflect.DeepEqual(got, []string{"/search?source=argus"}) {
		t.Fatalf("query path match = %v, want exact request URI", got)
	}
	if got := rt.matchingDirPaths("/prefix/login"); len(got) != 0 {
		t.Fatalf("suffix-only path unexpectedly matched: %v", got)
	}
}

func TestDirBruteCallbackSkipsUnmatchedPathInsert(t *testing.T) {
	urlMap := map[string]structs.URLEntity{
		"http://example.com": {
			IP:       "1.1.1.1",
			Port:     80,
			WebPaths: map[string]structs.UrlPathEntity{"/": {}},
		},
	}
	lock := &sync.Mutex{}
	rt := NewRuntime(
		urlMap,
		lock,
		nil,
		nil,
		nil,
		map[string][]string{"/admin": {"UnmatchedProduct"}},
		nil,
		map[string]structs.WorkFlowEntity{},
		map[string][]string{},
		&sync.Mutex{},
		nil,
	)

	rt.DirBruteCallback(runner.Result{
		URL:         "http://example.com/admin",
		Scheme:      "http",
		Host:        "example.com",
		Port:        "80",
		Path:        "/admin",
		StatusCode:  200,
		ContentType: "text/html",
		Hashes: map[string]interface{}{
			"body_md5":   "body-admin",
			"header_md5": "header-admin",
		},
	})

	entry := urlMap["http://example.com"]
	if _, ok := entry.WebPaths["/admin"]; ok {
		t.Fatalf("unexpected unmatched path inserted into URLMap")
	}
}

func TestDirBruteCallbackReportsEveryPathWhenAsked(t *testing.T) {
	var got []structs.OutputMessage
	rt := NewRuntime(
		map[string]structs.URLEntity{},
		&sync.Mutex{},
		nil,
		nil,
		nil,
		map[string][]string{"/admin": {"Demo"}},
		nil,
		map[string]structs.WorkFlowEntity{},
		map[string][]string{},
		&sync.Mutex{},
		func(msg structs.OutputMessage) { got = append(got, msg) },
	)
	rt.ReportAllDirProbes = true
	rt.DirBruteCallback(runner.Result{
		URL:           "http://example.com/admin",
		Path:          "/admin",
		StatusCode:    404,
		Title:         "missing",
		Body:          "<html>nope</html>",
		ContentLength: 16,
	})
	if len(got) != 1 || got[0].Type != "Dir-Probe" || got[0].Web.Status != "404" || got[0].AdditionalMsg != "<html>nope</html>" {
		t.Fatalf("expected dir probe miss with body, got %#v", got)
	}
}

func TestHostBindCallbackStoresChangedBinding(t *testing.T) {
	urlMap := map[string]structs.URLEntity{
		"http://1.1.1.1:80": {
			IP:   "1.1.1.1",
			Port: 80,
			WebPaths: map[string]structs.UrlPathEntity{
				"/": {Hash: "old-body", StatusCode: 200},
			},
		},
	}
	lock := &sync.Mutex{}
	rt := NewRuntime(urlMap, lock, map[string][]string{"1.1.1.1": {"example.com"}}, nil, nil, nil, nil, nil, map[string][]string{}, &sync.Mutex{}, nil)

	rt.HostBindCallback(runner.Result{
		URL:         "http://example.com",
		Scheme:      "http",
		Host:        "example.com",
		Port:        "80",
		Path:        "/",
		StatusCode:  200,
		Title:       "bound",
		A:           []string{"1.1.1.1"},
		ContentType: "text/html",
		Hashes: map[string]interface{}{
			"body_md5":   "new-body",
			"header_md5": "new-header",
		},
	})

	entry, ok := urlMap["http://example.com"]
	if !ok {
		t.Fatalf("expected host bind URL to be stored")
	}
	if _, ok := entry.WebPaths["/"]; !ok {
		t.Fatalf("expected host bind path to be recorded")
	}
}

func TestURLCallbackMarksHomepageNatural(t *testing.T) {
	urlMap := make(map[string]structs.URLEntity)
	rt := NewRuntime(urlMap, &sync.Mutex{}, nil, nil, nil, nil, nil, nil, map[string][]string{}, &sync.Mutex{}, nil)
	rt.URLCallback(runner.Result{
		URL:        "http://example.com/",
		Scheme:     "http",
		Host:       "example.com",
		Port:       "80",
		Path:       "/",
		StatusCode: 200,
		Hashes:     map[string]interface{}{"body_md5": "home", "header_md5": "hdr"},
	})
	if !urlMap["http://example.com"].WebPaths["/"].Natural {
		t.Fatal("homepage from HTTP probe must be marked natural")
	}
}

func TestDirBruteCallbackDoesNotMarkGeneric401AsProducts(t *testing.T) {
	urlMap := map[string]structs.URLEntity{
		"https://edu.example": {
			IP:   "1.1.1.1",
			Port: 443,
			WebPaths: map[string]structs.UrlPathEntity{
				"/": {Hash: "auth-gate", StatusCode: 401, Title: "401 Unauthorized", Natural: true},
			},
		},
	}
	var emitted []structs.OutputMessage
	rt := NewRuntime(
		urlMap,
		&sync.Mutex{},
		nil, nil, nil,
		map[string][]string{
			"/airflow/":       {"APACHE-Airflow"},
			"/geoserver/web/": {"GeoServer"},
			"/nacos/":         {"Alibaba-Nacos"},
		},
		[]structs.FingerPEntity{
			{ProductName: "APACHE-Airflow", AllString: `body="airflow"`, Rule: ddfinger.ParseRule(`body="airflow"`)},
			{ProductName: "GeoServer", AllString: `body="/geoserver/"`, Rule: ddfinger.ParseRule(`body="/geoserver/"`)},
			{ProductName: "Alibaba-Nacos", AllString: `body="/nacos/"`, Rule: ddfinger.ParseRule(`body="/nacos/"`)},
		},
		nil,
		map[string][]string{},
		&sync.Mutex{},
		func(msg structs.OutputMessage) { emitted = append(emitted, msg) },
	)

	denied := runner.Result{
		Scheme:      "https",
		Host:        "edu.example",
		Port:        "443",
		StatusCode:  401,
		Title:       "401 Unauthorized",
		ContentType: "text/html",
		Hashes:      map[string]interface{}{"body_md5": "auth-gate", "header_md5": "auth-hdr"},
	}
	for _, path := range []string{"/airflow/", "/geoserver/web/", "/nacos/"} {
		item := denied
		item.Path = path
		item.URL = "https://edu.example" + path
		item.Body = `<html>401 Unauthorized</html> URL: ` + item.URL
		rt.DirBruteCallback(item)
	}

	for _, msg := range emitted {
		if msg.Type == "Active-Finger" {
			t.Fatalf("generic 401 directory probes should not emit active fingerprints, got %#v", emitted)
		}
	}
	if len(rt.DirEvidenceResultMap) != 0 {
		t.Fatalf("401 path echo must not enter ResultMap evidence: %#v", rt.DirEvidenceResultMap)
	}
}

func TestDirBruteCallbackSuppressesHomepageCatchAllEvenWithProductTokens(t *testing.T) {
	urlMap := map[string]structs.URLEntity{
		"http://example.com": {
			IP:   "1.1.1.1",
			Port: 80,
			WebPaths: map[string]structs.UrlPathEntity{
				"/": {Hash: "same-gate", StatusCode: 401, Natural: true},
			},
		},
	}
	var emitted []structs.OutputMessage
	rt := NewRuntime(
		urlMap,
		&sync.Mutex{},
		nil, nil, nil,
		map[string][]string{"/seeyon/": {"致远互联-OA"}},
		[]structs.FingerPEntity{{
			ProductName: "致远互联-OA",
			AllString:   `body="seeyonProductId"`,
			Rule:        ddfinger.ParseRule(`body="seeyonProductId"`),
		}},
		nil,
		map[string][]string{},
		&sync.Mutex{},
		func(msg structs.OutputMessage) { emitted = append(emitted, msg) },
	)

	rt.DirBruteCallback(runner.Result{
		URL:         "http://example.com/seeyon/",
		Scheme:      "http",
		Host:        "example.com",
		Port:        "80",
		Path:        "/seeyon/",
		StatusCode:  401,
		Body:        `var seeyonProductId = "A8"`,
		Title:       "401 Unauthorized",
		ContentType: "text/html",
		Hashes:      map[string]interface{}{"body_md5": "same-gate", "header_md5": "hdr"},
	})

	for _, msg := range emitted {
		if msg.Type == "Active-Finger" {
			t.Fatalf("homepage catch-all 401 must not emit a product fingerprint, got %#v", emitted)
		}
	}
}

func TestDirBruteCallbackRecordsIndependentEvidenceForPOC(t *testing.T) {
	urlMap := map[string]structs.URLEntity{
		"http://example.com": {
			IP:       "1.1.1.1",
			Port:     80,
			WebPaths: map[string]structs.UrlPathEntity{"/": {Hash: "home", Natural: true}},
		},
	}
	var emitted []structs.OutputMessage
	rt := NewRuntime(
		urlMap,
		&sync.Mutex{},
		nil, nil, nil,
		map[string][]string{"/nacos/": {"Alibaba-Nacos"}},
		[]structs.FingerPEntity{{
			ProductName: "Alibaba-Nacos",
			AllString:   `title="Nacos"`,
			Rule:        ddfinger.ParseRule(`title="Nacos"`),
		}},
		nil,
		map[string][]string{},
		&sync.Mutex{},
		func(msg structs.OutputMessage) { emitted = append(emitted, msg) },
	)

	rt.DirBruteCallback(runner.Result{
		URL:         "http://example.com/nacos/",
		Scheme:      "http",
		Host:        "example.com",
		Port:        "80",
		Path:        "/nacos/",
		StatusCode:  200,
		Title:       "Nacos",
		Body:        `<html>/nacos/</html>`,
		ContentType: "text/html",
		Hashes:      map[string]interface{}{"body_md5": "nacos-login", "header_md5": "hdr"},
	})

	if len(emitted) != 1 || emitted[0].Type != "Active-Finger" || !reflect.DeepEqual(emitted[0].Finger, []string{"Alibaba-Nacos"}) {
		t.Fatalf("expected Nacos directory evidence, got %#v", emitted)
	}
	if emitted[0].AdditionalMsg != "[directory-probe]" {
		t.Fatalf("expected [directory-probe] tag, got %q", emitted[0].AdditionalMsg)
	}
	if !reflect.DeepEqual(rt.DirEvidenceResultMap["http://example.com/nacos/"], []string{"Alibaba-Nacos"}) {
		t.Fatalf("independent directory evidence must enter ResultMap key, got %#v", rt.DirEvidenceResultMap)
	}
	if urlMap["http://example.com"].WebPaths["/nacos/"].Natural {
		t.Fatal("directory-probe path must not be marked natural")
	}
}

func TestDirBruteCallbackFallbackDoesNotEnterEvidenceMap(t *testing.T) {
	urlMap := map[string]structs.URLEntity{
		"http://example.com": {
			IP:       "1.1.1.1",
			Port:     80,
			WebPaths: map[string]structs.UrlPathEntity{"/": {Natural: true}},
		},
	}
	dirFallback := make(map[string][]string)
	rt := NewRuntime(
		urlMap,
		&sync.Mutex{},
		nil, nil, nil,
		map[string][]string{"/admin": {"TestProduct"}},
		nil,
		map[string]structs.WorkFlowEntity{
			"TestProduct": {DirFallback: true},
		},
		dirFallback,
		&sync.Mutex{},
		nil,
	)

	rt.DirBruteCallback(runner.Result{
		URL:         "http://example.com/admin",
		Scheme:      "http",
		Host:        "example.com",
		Port:        "80",
		Path:        "/admin",
		StatusCode:  200,
		ContentType: "text/html",
		Hashes:      map[string]interface{}{"body_md5": "body-admin", "header_md5": "header-admin"},
	})

	if !reflect.DeepEqual(dirFallback["http://example.com"], []string{"TestProduct"}) {
		t.Fatalf("fallback observation = %#v", dirFallback)
	}
	if len(rt.DirEvidenceResultMap) != 0 {
		t.Fatalf("dir-fallback must not enter evidence/ResultMap: %#v", rt.DirEvidenceResultMap)
	}
}
