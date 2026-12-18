pragma circom 2.2.3;
include "circomlib/circuits/poseidon.circom";

// Isolated H2cum chain used in the single-circuit comparison of Section 4.3.
// The merged circuit would reuse the Identity Circuit's packing and H8
// computation and add only this chain. The 37 inputs are the packed values
// consumed by the on-chain cumulative hash.
template H2cumOnly() {
    signal input in[37];
    signal output out;

    component h[37];
    var cur;

    h[0] = Poseidon(2);
    h[0].inputs[0] <== 0;
    h[0].inputs[1] <== in[0];
    cur = h[0].out;

    for (var i = 1; i < 37; i++) {
        h[i] = Poseidon(2);
        h[i].inputs[0] <== cur;
        h[i].inputs[1] <== in[i];
        cur = h[i].out;
    }

    out <== cur;
}

component main = H2cumOnly();
