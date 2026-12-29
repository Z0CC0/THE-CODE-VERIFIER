package main
import ("net/http"; "os/exec")
func h(w http.ResponseWriter, r *http.Request) { n := r.URL.Query().Get("n"); o, _ := exec.Command("sh", "-c", "ping "+n).Output(); w.Write(o) }
func main() { http.HandleFunc("/", h); http.ListenAndServe(":80", nil) }
