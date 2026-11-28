package main

import "testing"

func TestJitterAccumulatorSkipsInitialZero(t *testing.T) {
	var jitter jitterAccumulator
	for _, latency := range []float64{320, 325, 317, 327} {
		jitter.observe(latency)
	}

	average, samples := jitter.average()
	if samples != 3 {
		t.Fatalf("samples = %d, want 3", samples)
	}
	const want = 23.0 / 3.0
	if average < want-0.001 || average > want+0.001 {
		t.Fatalf("average = %f, want %f", average, want)
	}
}

func TestAggregateResultsWeightsJitterAndSetsTarget(t *testing.T) {
	results := []result{
		{JitterMS: 5, JitterSamples: 1},
		{JitterMS: 10, JitterSamples: 3},
	}

	got := aggregateResults(results, "192.0.2.1:9999", 1, 1, 200, true)
	if got.Target != "192.0.2.1:9999" {
		t.Fatalf("target = %q", got.Target)
	}
	if got.JitterSamples != 4 {
		t.Fatalf("jitter samples = %d, want 4", got.JitterSamples)
	}
	if got.JitterMS != 8.8 {
		t.Fatalf("jitter = %f, want 8.8", got.JitterMS)
	}
}
