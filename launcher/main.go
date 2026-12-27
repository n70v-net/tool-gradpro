// The window of the program. It starts the bundled engine hidden, shows its page in a WebView2 window
// (part of Windows 11 and most Windows 10), and stops the engine when the window closes.
package main

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
)

const title = "فريق الفحص"

func message(text string) {
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString(title)
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), 0x00100000|0x00080000)
}

// openWithoutWebView uses Edge as a plain window, or the default browser as a last resort.
func openWithoutWebView(url, data string) {
	for _, root := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles")} {
		edge := filepath.Join(root, "Microsoft", "Edge", "Application", "msedge.exe")
		if _, err := os.Stat(edge); err == nil {
			cmd := exec.Command(edge, "--app="+url, "--user-data-dir="+filepath.Join(data, "edge"), "--no-first-run")
			if cmd.Run() == nil {
				return
			}
		}
	}
	exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	message("فتحت البرنامج في المتصفح.\nاضغط «موافق» لما تخلص عشان يقفل.")
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		message(err.Error())
		return
	}
	dir := filepath.Dir(exe)
	data := filepath.Join(os.Getenv("LOCALAPPDATA"), "FareeqFahs")
	os.MkdirAll(data, 0o700)
	log, _ := os.Create(filepath.Join(data, "engine.log"))

	engine := exec.Command(filepath.Join(dir, "runtime", "python.exe"), "-I", "-B", "-X", "utf8", filepath.Join(dir, "app", "server.py"), "--child")
	engine.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	in, _ := engine.StdinPipe()
	out, _ := engine.StdoutPipe()
	engine.Stderr = log
	if err := engine.Start(); err != nil {
		message("ما قدرت أشغل المحرك. أعد تثبيت البرنامج.\n" + err.Error())
		return
	}
	reader := bufio.NewReader(out)
	line, err := reader.ReadString('\n')
	url := strings.TrimSpace(line)
	if err != nil || !strings.HasPrefix(url, "http://127.0.0.1:") {
		message("المحرك ما اشتغل. التفاصيل في:\n" + filepath.Join(data, "engine.log"))
		engine.Process.Kill()
		return
	}
	go io.Copy(log, reader)
	defer func() {
		in.Close()
		done := make(chan struct{})
		go func() { engine.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			engine.Process.Kill()
		}
	}()

	if len(os.Args) > 1 && os.Args[1] == "--check" { // used to test the engine without a window
		log.WriteString("engine ok " + url + "\n")
		return
	}
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		DataPath:      filepath.Join(data, "webview"),
		AutoFocus:     true,
		WindowOptions: webview2.WindowOptions{Title: title, Width: 1180, Height: 860, IconId: 1, Center: true},
	})
	if w == nil {
		openWithoutWebView(url, data)
		return
	}
	defer w.Destroy()
	w.SetSize(720, 560, webview2.HintMin)
	w.Navigate(url)
	w.Run()
}
