// TLSH near-duplicate clustering (single linkage). Reads file paths on stdin, writes "path<TAB>cluster<TAB>tlsh" lines.
#include "tlsh.h"
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>
#include <numeric>
#include <string>
#include <vector>
using namespace std;
static int find(vector<int>& p, int x) { while (p[x] != x) { p[x] = p[p[x]]; x = p[x]; } return x; }
int main(int argc, char** argv) {
  int thr = argc > 1 ? atoi(argv[1]) : 40;
  vector<string> paths; string line;
  while (getline(cin, line)) if (!line.empty()) paths.push_back(line);
  size_t n = paths.size();
  vector<Tlsh> h(n); vector<char> ok(n, 0); vector<string> dig(n);
  for (size_t i = 0; i < n; i++) {
    ifstream f(paths[i], ios::binary); string buf((istreambuf_iterator<char>(f)), istreambuf_iterator<char>());
    h[i].final((const unsigned char*)buf.data(), buf.size());
    if (h[i].isValid()) { ok[i] = 1; dig[i] = h[i].getHash(); }
  }
  vector<int> p(n); iota(p.begin(), p.end(), 0);
  for (size_t i = 0; i < n; i++) if (ok[i]) for (size_t j = i + 1; j < n; j++) if (ok[j] && find(p, i) != find(p, j)) {
    int d = h[i].totalDiff(&h[j], true);
    if (d <= thr) p[find(p, i)] = find(p, j);
  }
  for (size_t i = 0; i < n; i++) cout << paths[i] << "\t" << find(p, i) << "\t" << (ok[i] ? dig[i] : "-") << "\n";
}
