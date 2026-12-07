// nexus is an experiment queue for an inference test machine: jobs go in as JSON
// documents, a runner works through them, and results come out as numbers.
package main

import "github.com/Work-Fort/Nexus/scheduler/cmd"

func main() { cmd.Execute() }
