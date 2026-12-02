import { Link } from "react-router-dom";

export default function NotFound() {
  return (
    <div className="py-24 text-center">
      <p className="font-mono text-sm text-acid">404</p>
      <h1 className="mt-2 text-4xl font-bold">Nothing here.</h1>
      <Link to="/" className="btn btn-primary mt-8">Back to scanning</Link>
    </div>
  );
}
