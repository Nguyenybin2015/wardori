export function Comment({ body }: { body: string }) {
  // ruleid: wdr-js-react-unsanitized-html
  return <div dangerouslySetInnerHTML={{ __html: body }} />;
}
export function SafeComment({ body }: { body: string }) {
  // ok: wdr-js-react-unsanitized-html
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(body) }} />;
}
export const Styles = () => {
  // ok: wdr-js-react-unsanitized-html
  return <style dangerouslySetInnerHTML={{ __html: 'body{margin:0}' }} />;
};
export function Search() {
  const [params] = useSearchParams();
  const q = params.get('q');
  // ruleid: wdr-js-dom-xss
  return <div dangerouslySetInnerHTML={{ __html: q }} />;
}
