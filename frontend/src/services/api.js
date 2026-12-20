/**
 * X-VISER API Service
 * FastAPI Backend Integration
 */

const API_BASE = 'http://localhost:5000/api';

class ApiService {
  constructor() {
    this.token = localStorage.getItem('token');
  }

  setToken(token) {
    this.token = token;
    if (token) {
      localStorage.setItem('token', token);
    } else {
      localStorage.removeItem('token');
    }
  }

  getHeaders(isFormData = false) {
    const headers = {};
    if (!isFormData) {
      headers['Content-Type'] = 'application/json';
    }
    if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`;
    }
    return headers;
  }

  async handleResponse(response) {
    const data = await response.json();
    if (!response.ok) {
      const msg = data.detail || data.error || JSON.stringify(data);
      throw new Error(msg);
    }
    return data;
  }

  // ─── Auth Endpoints ──────────────────────────────────────────
  async register(fullName, email, password) {
    const res = await fetch(`${API_BASE}/auth/register`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ fullName, email, password }),
    });
    return this.handleResponse(res);
  }

  async login(email, password) {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ email, password }),
    });
    const data = await this.handleResponse(res);
    if (data.access_token) {
      this.setToken(data.access_token);
    }
    return data;
  }

  async updateProfile(fullName, organization) {
    const res = await fetch(`${API_BASE}/auth/profile`, {
      method: 'PUT',
      headers: this.getHeaders(),
      body: JSON.stringify({ fullName, organization }),
    });
    return this.handleResponse(res);
  }

  async changePassword(currentPassword, newPassword) {
    const res = await fetch(`${API_BASE}/auth/change-password`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ currentPassword, newPassword }),
    });
    return this.handleResponse(res);
  }

  async deleteAccount(password) {
    const res = await fetch(`${API_BASE}/auth/delete-account`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ password }),
    });
    return this.handleResponse(res);
  }

  async getProfile() {
    const res = await fetch(`${API_BASE}/auth/me`, {
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  // ─── Module 2: Detect Vulnerabilities ────────────────────────
  async uploadAndAnalyze(file, scanMode = 'fast') {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('scan_mode', scanMode);
    const jobId = 'JOB-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    formData.append('job_id', jobId);
    try {
      localStorage.setItem('xviser_active_job', JSON.stringify({ jobId: jobId, file: file && file.name, mode: scanMode, startedAt: Date.now() }));
      window.dispatchEvent(new CustomEvent('xviser:scan-start', { detail: { jobId: jobId } }));
    } catch (e) { /* progress page is optional */ }

    const res = await fetch(`${API_BASE}/module2/detect`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${this.token}`,
      },
      body: formData,
    });
    return this.handleResponse(res);
  }

  // ─── Module 2: Get Scans ─────────────────────────────────────
  async getScans() {
    const res = await fetch(`${API_BASE}/module2/scans`, {
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  async getScan(scanId) {
    const res = await fetch(`${API_BASE}/module2/scans/${scanId}`, {
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  // ─── Module 2: Stats ─────────────────────────────────────────
  async getStats() {
    const res = await fetch(`${API_BASE}/module2/stats`, {
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }
    // ─── Module 3: Exploit Validation (KLEE) ──────────────────────
  async validateAllFindings(scanId, limit = 5) {
    const res = await fetch(`${API_BASE}/module3/validate-all/${scanId}?limit=${limit}`, {
      method: 'POST',
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  async validateOneFinding(scanId, vulnerabilityIndex) {
    const res = await fetch(`${API_BASE}/module3/validate/${scanId}/${vulnerabilityIndex}`, {
      method: 'POST',
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  async getValidationResults(scanId) {
    const res = await fetch(`${API_BASE}/module3/results/${scanId}`, {
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }
  
    // ─── Module 4: LLM-Enhanced Patch Generation ──────────────────
  async generatePatches(scanId, vulnerabilityIndex, deepVerification = false) {
    const res = await fetch(
      `${API_BASE}/module4/generate/${scanId}/${vulnerabilityIndex}?deep_verification=${deepVerification}`,
      { method: 'POST', headers: this.getHeaders() }
    );
    return this.handleResponse(res);
  }

  async regeneratePatches(scanId, vulnerabilityIndex, feedback = null, deepVerification = false) {
    const res = await fetch(`${API_BASE}/module4/regenerate/${scanId}/${vulnerabilityIndex}`, {
      method: 'POST',
      headers: { ...this.getHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ feedback, deep_verification: deepVerification }),
    });
    return this.handleResponse(res);
  }

  async acceptPatch(scanId, vulnerabilityIndex, patchId) {
    const res = await fetch(`${API_BASE}/module4/patches/${scanId}/${vulnerabilityIndex}/${patchId}/accept`, {
      method: 'POST', headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  async rejectPatch(scanId, vulnerabilityIndex, patchId) {
    const res = await fetch(`${API_BASE}/module4/patches/${scanId}/${vulnerabilityIndex}/${patchId}/reject`, {
      method: 'POST', headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  async listPatches(scanId) {
    const res = await fetch(`${API_BASE}/module4/patches/${scanId}`, { headers: this.getHeaders() });
    return this.handleResponse(res);
  }

    // ─── Module 5: Hybrid Patch Validation (FFIPN) ────────────────
  async validatePatchFFIPN(scanId, vulnerabilityIndex, patchId, runFuzz = true, fuzzIterations = 200) {
    const res = await fetch(`${API_BASE}/module5/validate/${scanId}/${vulnerabilityIndex}/${patchId}`, {
      method: 'POST',
      headers: { ...this.getHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ run_fuzz: runFuzz, fuzz_iterations: fuzzIterations }),
    });
    return this.handleResponse(res);
  }

  async getFFIPNResult(scanId, vulnerabilityIndex, patchId) {
    const res = await fetch(`${API_BASE}/module5/result/${scanId}/${vulnerabilityIndex}/${patchId}`, {
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  // Powers the thumbs up/down widget on the Patch Validation FFIPN
  // dashboard - label is 1 (good patch) or 0 (not a good patch).
  // Writes straight into backend/data/ffipn_training_log.jsonl so the
  // next `python -m module5.train_ffipn` run can use it.
  async labelPatch(scanId, vulnerabilityIndex, patchId, label) {
    const res = await fetch(`${API_BASE}/module5/label/${scanId}/${vulnerabilityIndex}/${patchId}`, {
      method: 'POST',
      headers: { ...this.getHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ label }),
    });
    return this.handleResponse(res);
  }

    // ─── Module 6: Explainable Reporting ──────────────────────────
  async getScanReport(scanId) {
    const res = await fetch(`${API_BASE}/module6/report/${scanId}`, {
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  // Module 7: Evaluation & Benchmarking
  async getModule7Summary() {
    const res = await fetch(`${API_BASE}/module7/summary`, {
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  // ─── Logout ──────────────────────────────────────────────────
  async getScanProgress(jobId, since = 0) {
    const res = await fetch(`${API_BASE}/module2/progress/${jobId}?since=${since}`, {
      headers: this.getHeaders(),
    });
    if (res.status === 404) return null;
    return this.handleResponse(res);
  }

  async controlScan(jobId, action) {
    const res = await fetch(`${API_BASE}/module2/progress/${jobId}/${action}`, {
      method: 'POST',
      headers: this.getHeaders(),
    });
    return this.handleResponse(res);
  }

  logout() {
    this.setToken(null);
  }
}

// Singleton instance
const api = new ApiService();
export default api;