package handlers

import (
	"fmt"
	"sync/atomic"
	"testing"
)

// memdbSeq garantit un nom de base :memory: unique par appel, afin que le
// cache partagé (cache=shared) isole chaque test.
var memdbSeq uint64

// uniqueMemoryDSN renvoie un DSN SQLite vers une base en mémoire PARTAGÉE
// (cache=shared). Sans cache partagé, chaque connexion du pool reçoit sa propre
// base vide, ce qui casse la visibilité du schéma (erreurs "no such table") ;
// et forcer SetMaxOpenConns(1) pour contourner cela bloque les handlers qui ont
// besoin de plusieurs connexions simultanées (ex. GetAgentsHandler). Le cache
// partagé permet au pool de grandir tout en voyant la même base.
func uniqueMemoryDSN(t *testing.T) string {
	t.Helper()
	n := atomic.AddUint64(&memdbSeq, 1)
	return fmt.Sprintf("file:memdb_%d?mode=memory&cache=shared", n)
}
