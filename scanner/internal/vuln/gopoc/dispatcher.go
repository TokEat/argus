// Package gopoc Go 原生 PoC 引擎。
// 桥接层：底层调用 gopocs 包的原始实现。
package gopoc

import (
	"github.com/TokEat/argus/scanner/gopocs"
	"github.com/TokEat/argus/scanner/structs"
)

func DispatchWithCreds(ipPortMap map[string]string, fingerprints map[string][]string, goPocThreads int, creds gopocs.DispatchCreds, nucleiResults []gopocs.NucleiResult, emit func(structs.OutputMessage)) ([]structs.GoPocsResultType, error) {
	return gopocs.DispatchWithPresentationAndCreds(ipPortMap, fingerprints, goPocThreads, creds, nucleiResults, emit, gopocs.Presentation{})
}

func DispatchMachineWithCreds(ipPortMap map[string]string, fingerprints map[string][]string, goPocThreads int, creds gopocs.DispatchCreds, nucleiResults []gopocs.NucleiResult, emit func(structs.OutputMessage)) ([]structs.GoPocsResultType, error) {
	return gopocs.DispatchWithPresentationAndCreds(ipPortMap, fingerprints, goPocThreads, creds, nucleiResults, emit, gopocs.Presentation{MachineOutput: true})
}

// TelnetCVEOnly 高危 CVE 专项检测（不依赖 GoPoc 开关）。
func TelnetCVEOnly(ipPortMap map[string]string, goPocThreads int, password string, passwordFile string, modules string, emit func(structs.OutputMessage)) ([]structs.GoPocsResultType, error) {
	return gopocs.TelnetBypassDispatchScopedWithModules(ipPortMap, goPocThreads, password, passwordFile, modules, emit)
}
