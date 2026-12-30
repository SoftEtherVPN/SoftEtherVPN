package main

import (
 "strings"
 "testing"
)

func TestProfileReadLimit(t *testing.T) {
 exact := "{}" + strings.Repeat(" ", maxProfileBytes-2)
 if _, err := decodeProfile(strings.NewReader(exact)); err != nil {
  t.Fatal("valid boundary rejected")
 }
 for _, input := range []string{exact+" ", "{}{}", `{"unknown":1}`, ""} {
  if _, err := decodeProfile(strings.NewReader(input)); err == nil {
   t.Fatal("invalid input accepted")
  }
 }
}
