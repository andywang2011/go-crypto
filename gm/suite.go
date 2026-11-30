package gm

import (
	"github.com/andywang2011/go-crypto/suite"
)

type gmSuite struct{}

func (gmSuite) ID() suite.ID       { return suite.GM }
func (gmSuite) FieldAEAD() string { return IDSM4GCM }

func init() {
	suite.Register(gmSuite{})
}
