package store

import (
	"reflect"
	"testing"
)

// TestSplitSQLBatches exercises the T-SQL batch separator. It is a table test
// that documents the actual behaviour of splitSQLBatches, including the subtle
// cases (block comments, string literals, CRLF, empty batches).
//
// Note on empty batches: splitSQLBatches itself preserves an empty batch when a
// GO directive is leading or consecutive (it appends the current builder even
// when empty). The consumer (execMigration) is what skips whitespace-only
// batches, so the "empty batches skipped" contract is enforced there — the
// splitter returns them, the runner filters them.
func TestSplitSQLBatches(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "single GO",
			input: "GO",
			// A lone GO yields two empty batches; the consumer skips both.
			want: []string{"", ""},
		},
		{
			name:  "lowercase go",
			input: "go",
			want:  []string{"", ""},
		},
		{
			name:  "surrounding whitespace",
			input: "  GO  ",
			want:  []string{"", ""},
		},
		{
			name:  "GO with trailing comment",
			input: "GO -- comment",
			want:  []string{"", ""},
		},
		{
			name:  "x -- GO is not a separator",
			input: "SELECT 1\nx -- GO\nSELECT 2\n",
			// The line "x -- GO" is not a batch directive (the text before the
			// comment is "x"), so the whole script stays one batch.
			want: []string{"SELECT 1\nx -- GO\nSELECT 2\n\n"},
		},
		{
			name:  "no GO single batch",
			input: "SELECT 1\nSELECT 2\n",
			want:  []string{"SELECT 1\nSELECT 2\n\n"},
		},
		{
			name:  "GO inside a block comment is not a separator",
			input: "/* GO */\n",
			want:  []string{"/* GO */\n\n"},
		},
		{
			name:  "GO inside a multi-line string literal splits",
			input: "PRINT 'a\nGO\nb'\n",
			// Naive splitter: a standalone GO line is a batch directive even when
			// it appears inside a multi-line string literal. Documented as "splits".
			want: []string{"PRINT 'a\n", "b'\n\n"},
		},
		{
			name:  "CRLF line endings",
			input: "SELECT 1\r\nGO\r\nSELECT 2\r\n",
			// TrimSpace strips the \r before the GO comparison, so GO is still a
			// directive; the \r is preserved in the batch text.
			want: []string{"SELECT 1\r\n", "SELECT 2\r\n\n"},
		},
		{
			name:  "consecutive GO preserves an empty batch",
			input: "A\nGO\nGO\nB\n",
			// Two consecutive GO directives leave an empty batch between them,
			// which execMigration filters out.
			want: []string{"A\n", "", "B\n\n"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := splitSQLBatches(c.input)
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("splitSQLBatches(%q) = %#v, want %#v", c.input, got, c.want)
			}
		})
	}
}
