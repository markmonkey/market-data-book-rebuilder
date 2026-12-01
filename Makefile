CXX ?= g++
CXXFLAGS ?= -O2 -std=c++20 -Wall -Wextra -Icpp
LDFLAGS ?=

BIN_DIR := bin
LIB_SRC := cpp/pcap.cpp cpp/protocol.cpp cpp/sequencer.cpp cpp/book.cpp cpp/snapshot_writer.cpp
LIB_OBJ := $(LIB_SRC:.cpp=.o)
OBJ := cpp/main.o $(LIB_OBJ)
BIN := $(BIN_DIR)/build-book
TEST_BIN := tests/test_protocol

.PHONY: build clean test run

build: $(BIN)

$(BIN): $(OBJ)
	mkdir -p $(BIN_DIR)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJ) $(LDFLAGS)

cpp/%.o: cpp/%.cpp $(wildcard cpp/*.hpp)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(TEST_BIN): tests/test_protocol.cpp $(LIB_OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

test: $(TEST_BIN) $(BIN)
	./$(TEST_BIN)
	python3 tests/test_replay.py ./$(BIN)

run: build
	./$(BIN) --input input.pcap --output output.csv

clean:
	rm -f $(OBJ) $(BIN) $(TEST_BIN) test_output.csv
