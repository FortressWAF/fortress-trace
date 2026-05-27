// File: internal/parser/evtx_other.go
//go:build !windows

package parser

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

type evtxParserOther struct{}

func init() {
	Register(&evtxParserOther{})
}

func (p *evtxParserOther) Name() string { return "evtx" }

func (p *evtxParserOther) CanParse(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".evtx" || ext == ".evt"
}

func (p *evtxParserOther) Parse(ctx context.Context, path string, out chan<- *timeline.Event, errs chan<- error) {
	defer func() {
		if r := recover(); r != nil {
			errs <- fmt.Errorf("parser panic (this is a bug, please report): %v", r)
		}
	}()
	defer close(out)
	defer close(errs)

	events, err := parseEVTXFile(ctx, path)
	if err != nil {
		errs <- fmt.Errorf("evtx parse %s: %w", path, err)
		return
	}
	for _, e := range events {
		select {
		case <-ctx.Done():
			return
		case out <- e:
		}
	}
}

func parseEVTXFile(ctx context.Context, path string) ([]*timeline.Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	hdr := make([]byte, 8)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return nil, fmt.Errorf("reading header: %w", err)
	}
	if string(hdr) != "ElfFile\x00" {
		return nil, fmt.Errorf("not an EVTX file: bad magic")
	}

	info, _ := f.Stat()
	if info != nil {
		tz := time.UTC
		if v := ctx.Value("timezone"); v != nil {
			if s, ok := v.(string); ok {
				if loc, err := time.LoadLocation(s); err == nil {
					tz = loc
				}
			}
		}
		return extractEventsFromXML(ctx, f, info.ModTime().In(tz))
	}
	return nil, nil
}

type evtxEvent struct {
	System struct {
		EventID struct {
			Value string `xml:"value,attr"`
		} `xml:"EventID"`
		Level     string `xml:"Level"`
		Task      string `xml:"Task"`
		Opcode    string `xml:"Opcode"`
		Keywords  string `xml:"Keywords"`
		Provider  struct {
			Name string `xml:"name,attr"`
		} `xml:"Provider"`
		Channel    string `xml:"Channel"`
		Computer   string `xml:"Computer"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Security struct {
			UserID string `xml:"UserID"`
		} `xml:"Security"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Data []struct {
			Name  string `xml:"name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"UserData"`
}

func extractEventsFromXML(ctx context.Context, r io.ReadSeeker, modTime time.Time) ([]*timeline.Event, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("reading evtx content: %w", err)
	}

	var events []*timeline.Event
	searchPos := 0
	for {
		select {
		case <-ctx.Done():
			return events, ctx.Err()
		default:
		}

		startTag := []byte("<Event")
		idx := indexAt(data, startTag, searchPos)
		if idx < 0 {
			break
		}
		endTag := []byte("</Event>")
		endIdx := indexAt(data, endTag, idx+len(startTag))
		if endIdx < 0 {
			break
		}
		endIdx += len(endTag)

		xmlBlock := data[idx:endIdx]
		var evt evtxEvent
		if err := xml.Unmarshal(xmlBlock, &evt); err != nil {
			searchPos = endIdx
			continue
		}

		e := convertEVTXEvent(&evt, modTime)
		if e != nil {
			events = append(events, e)
		}
		searchPos = endIdx
	}
	return events, nil
}

func convertEVTXEvent(evt *evtxEvent, modTime time.Time) *timeline.Event {
	fields := make(map[string]string, 16)
	fields["event_id"] = evt.System.EventID.Value
	fields["level"] = evt.System.Level
	fields["task"] = evt.System.Task
	fields["opcode"] = evt.System.Opcode
	fields["keywords"] = evt.System.Keywords
	fields["provider_name"] = evt.System.Provider.Name
	fields["channel"] = evt.System.Channel
	fields["computer"] = evt.System.Computer
	fields["user_id"] = evt.System.Security.UserID

	ts := modTime
	if evt.System.TimeCreated.SystemTime != "" {
		if t, err := time.Parse(time.RFC3339, evt.System.TimeCreated.SystemTime); err == nil {
			ts = t
		} else if t, err := time.Parse("2006-01-02T15:04:05.000Z", evt.System.TimeCreated.SystemTime); err == nil {
			ts = t
		}
	}

	for _, d := range evt.EventData.Data {
		if d.Name != "" {
			fields["event_data_"+d.Name] = d.Value
		}
	}
	for _, d := range evt.UserData.Data {
		if d.Name != "" {
			fields["event_data_"+d.Name] = d.Value
		}
	}

	e := timeline.NewEvent(ts, timeline.SourceEVTX, "", fields)
	e.Source = timeline.SourceEVTX
	return e
}

func indexAt(data []byte, needle []byte, start int) int {
	if start >= len(data) {
		return -1
	}
	idx := indexBytes(data[start:], needle)
	if idx < 0 {
		return -1
	}
	return start + idx
}

func indexBytes(data, needle []byte) int {
	if len(needle) == 0 {
		return 0
	}
	if len(needle) > len(data) {
		return -1
	}
	for i := 0; i <= len(data)-len(needle); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			if data[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}


