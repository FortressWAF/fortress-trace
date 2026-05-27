// File: internal/parser/evtx_windows.go
//go:build windows

package parser

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/fortress-trace/fortress-trace/internal/timeline"
	"golang.org/x/sys/windows"
)

type evtxParserWindows struct{}

func init() {
	Register(&evtxParserWindows{})
}

func (p *evtxParserWindows) Name() string { return "evtx" }

func (p *evtxParserWindows) CanParse(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".evtx" || ext == ".evt"
}

func (p *evtxParserWindows) Parse(ctx context.Context, path string, out chan<- *timeline.Event, errs chan<- error) {
	defer func() {
		if r := recover(); r != nil {
			errs <- fmt.Errorf("parser panic (this is a bug, please report): %v", r)
		}
	}()
	defer close(out)
	defer close(errs)

	err := parseWindowsEVTX(ctx, path, out)
	if err != nil {
		errs <- fmt.Errorf("evtx parse %s: %w", path, err)
	}
}

func parseWindowsEVTX(ctx context.Context, path string, out chan<- *timeline.Event) error {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}

	handle, err := windows.EvtQuery(windows.EvtQueryFilePath, pathPtr, nil, 0)
	if err != nil {
		return fmt.Errorf("evt query: %w", err)
	}
	defer windows.EvtClose(handle)

	buf := make([]byte, 65536)
	var numReturned uint32
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		eventHandles := make([]windows.EvtHandle, 1)
		err := windows.EvtNext(handle, 1, &eventHandles[0], 0, 0, &numReturned)
		if err != nil {
			if err == windows.ERROR_NO_MORE_ITEMS {
				break
			}
			return fmt.Errorf("evt next: %w", err)
		}
		if numReturned == 0 {
			break
		}

		for _, eh := range eventHandles {
			if eh == 0 {
				continue
			}
			func() {
				defer windows.EvtClose(eh)

				var bufUsed uint32
				err := windows.EvtRender(0, eh, windows.EvtRenderEventXml, uint32(len(buf)), &buf[0], &bufUsed, nil)
				if err != nil {
					return
				}
				xmlStr := windows.UTF16ToString(buf[:bufUsed/2])
				e := convertEVTXFromXML(xmlStr)
				if e != nil {
					select {
					case <-ctx.Done():
					case out <- e:
					}
				}
			}()
		}

		_ = numReturned
	}
	return nil
}

func convertEVTXFromXML(xmlStr string) *timeline.Event {
	fields := make(map[string]string, 16)

	eventID := extractXMLField(xmlStr, "EventID", "value")
	if eventID != "" {
		fields["event_id"] = eventID
	}
	fields["level"] = extractXMLField(xmlStr, "Level", "")
	fields["task"] = extractXMLField(xmlStr, "Task", "")
	fields["opcode"] = extractXMLField(xmlStr, "Opcode", "")
	fields["keywords"] = extractXMLField(xmlStr, "Keywords", "")
	fields["provider_name"] = extractXMLAttr(xmlStr, "Provider", "name")
	fields["channel"] = extractXMLField(xmlStr, "Channel", "")
	fields["computer"] = extractXMLField(xmlStr, "Computer", "")
	fields["user_id"] = extractXMLField(xmlStr, "UserID", "")

	timeStr := extractXMLAttr(xmlStr, "TimeCreated", "SystemTime")
	ts := time.Now().UTC()
	if timeStr != "" {
		if t, err := time.Parse(time.RFC3339, timeStr); err == nil {
			ts = t
		}
	}

	extractEventData(xmlStr, fields)

	e := timeline.NewEvent(ts, timeline.SourceEVTX, xmlStr, fields)
	e.Source = timeline.SourceEVTX
	return e
}

func extractXMLField(xml, tag, attr string) string {
	start := strings.Index(xml, "<"+tag)
	if start < 0 {
		return ""
	}
	end := strings.Index(xml[start:], "</"+tag+">")
	if end < 0 {
		end = strings.Index(xml[start:], "/>")
		if end < 0 {
			return ""
		}
		return ""
	}
	content := xml[start : start+end]
	if attr != "" {
		attrMarker := attr + `="`
		ai := strings.Index(content, attrMarker)
		if ai >= 0 {
			av := content[ai+len(attrMarker):]
			eq := strings.Index(av, `"`)
			if eq >= 0 {
				return av[:eq]
			}
		}
	}
	gt := strings.Index(content, ">")
	if gt < 0 {
		return ""
	}
	return content[gt+1:]
}

func extractXMLAttr(xml, tag, attr string) string {
	start := strings.Index(xml, "<"+tag)
	if start < 0 {
		return ""
	}
	end := strings.Index(xml[start:], ">")
	if end < 0 {
		return ""
	}
	content := xml[start : start+end]
	attrMarker := attr + `="`
	ai := strings.Index(content, attrMarker)
	if ai < 0 {
		return ""
	}
	av := content[ai+len(attrMarker):]
	eq := strings.Index(av, `"`)
	if eq < 0 {
		return ""
	}
	return av[:eq]
}

func extractEventData(xml string, fields map[string]string) {
	marker := "<Data "
	idx := 0
	for {
		start := strings.Index(xml[idx:], marker)
		if start < 0 {
			break
		}
		start += idx
		end := strings.Index(xml[start:], "</Data>")
		if end < 0 {
			break
		}
		block := xml[start : start+end]
		name := extractXMLAttrInner(block, "name")
		gt := strings.Index(block, ">")
		value := ""
		if gt >= 0 {
			value = block[gt+1:]
		}
		if name != "" && value != "" {
			fields["event_data_"+name] = value
		}
		idx = start + end + len("</Data>")
	}
}

func extractXMLAttrInner(xml, attr string) string {
	attrMarker := attr + `="`
	ai := strings.Index(xml, attrMarker)
	if ai < 0 {
		return ""
	}
	av := xml[ai+len(attrMarker):]
	eq := strings.Index(av, `"`)
	if eq < 0 {
		return ""
	}
	return av[:eq]
}
