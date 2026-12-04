package main

import (
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
)

type Note struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Archived bool   `json:"archived"`
}

var (
	mu     sync.Mutex
	nextID = 1
	notes  = []Note{}
)

func route(pattern string, handler http.HandlerFunc) { http.HandleFunc(pattern, handler) }

func main() {
	route("GET /notes", listNotes)
	route("POST /notes", createNote)
	route("POST /notes/{id}/archive", archiveNote)
	port := os.Getenv("PORT")
	if port == "" {
		port = os.Getenv("CAPCOV_PORT")
	}
	http.ListenAndServe("127.0.0.1:"+port, nil)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func listNotes(w http.ResponseWriter, _ *http.Request) {
	mu.Lock()
	snapshot := append([]Note(nil), notes...)
	mu.Unlock()
	writeJSON(w, http.StatusOK, snapshot)
}

func createNote(w http.ResponseWriter, r *http.Request) {
	var title string
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var req struct {
			Title string `json:"title"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		title = req.Title
	} else {
		title = r.FormValue("title")
	}
	if strings.TrimSpace(title) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "title is required"})
		return
	}
	mu.Lock()
	note := Note{ID: strconv.Itoa(nextID), Title: title, Archived: false}
	nextID++
	notes = append(notes, note)
	mu.Unlock()
	writeJSON(w, http.StatusCreated, note)
}

func archiveNote(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	mu.Lock()
	defer mu.Unlock()
	for i := range notes {
		if notes[i].ID == id {
			notes[i].Archived = true
			writeJSON(w, http.StatusOK, notes[i])
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "note not found"})
}
